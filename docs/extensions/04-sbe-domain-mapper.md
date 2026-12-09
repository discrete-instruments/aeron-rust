# SBE Domain Mapper

A compile-time generator that produces adapters (SBE → domain) and proxies (domain → SBE)
from an SBE schema, so application code is written against a domain model and never touches
flyweights.

```
Compile time:  SBE schema ──▶ Domain Mapper ──▶ generated adapters + proxies
Run time:      SBE ──▶ adapters ──▶ domain model ──▶ proxies ──▶ SBE
```

The generator embeds the safety rules that are otherwise learned the hard way:

| Hazard | Rule enforced |
|---|---|
| Field access order for var-length fields and repeating groups | Emitted access follows schema order; corruption from out-of-order reads is impossible |
| Flyweight used past its data lifetime | Adapter materialises the domain object before the buffer is released |
| Truncated-message buffer overrun | Length checks against the remaining message, on by default |
| Out-of-range field values | Schema and spec range validation, on by default |
| Copy overhead | Zero-copy `try claim` path into the publication buffer |
| Drift across teams | One generated shape per schema |
| Schema churn | Adapters and proxies regenerate with the schema |

## 1. Pipeline

- Java 17+.
- SBE schemas in, e.g., `src/main/resources/sbe/`.
- A manifest `src/main/resources/sbe-schema-manifest.txt` lists schema paths **relative** to
  `src/main/resources`, one per line:

```
sbe/schema1.xml
sbe/schema2.xml
```

- `src/main/resources` goes on the annotation-processor classpath.
- `java.base/jdk.internal.misc` must be opened because Agrona uses it and the processor uses
  Agrona for SBE IR:

```groovy
tasks.withType(JavaCompile::class).configureEach {
    options.isFork = true
    options.forkOptions.jvmArgs = listOf("--add-opens=java.base/jdk.internal.misc=ALL-UNNAMED")
}
```

```groovy
dependencies {
    compileOnly "…:sbe-domain-mapping-annotations:$VERSION"
    annotationProcessor "…:sbe-domain-mapping-processor:$VERSION"
    annotationProcessor files("src/main/resources")
}
```

Schemas may live in another module; add that project to `annotationProcessor` and keep its
manifest and schemas under its own `src/main/resources`.

A message missing from every schema is a compile error.

## 2. Annotations

### 2.1 `@GenerateAdapterBaseClass`

Generates a base adapter that decodes a message, adapts representations, and calls handler
methods. Handler classes come from `handlerClasses`; the methods are the ones annotated
`@SbeMessage`. The generated class is the SBE→domain bridge; the user class extends it.

```java
@GenerateAdapterBaseClass(
    className = "MyAdapterBase",
    handlerClasses = {MyHandler.class},
    returnType = void.class
)
public class MyAdapter extends MyAdapterBase { }
```

Attributes: `className`, `handlerClasses`, `returnType`, plus `checkFieldValuesAreInRange`
and `preventBufferOverruns` (both default on; see §5).

Adapters may use `@DomainFactory`, `@ValueConverter`, and `@DataViewFactory` methods.

### 2.2 `@GenerateProxyBaseClass`

Generates a base proxy that encodes a message per proxy method where the target class is in
`targetClasses` and the method is annotated `@SbeMessage`. Domain→SBE bridge.

```java
@GenerateProxyBaseClass(
    className = "MyProxyBase",
    targetClasses = {MyHandler.class},
    proxyOfferStrategy = ProxyOfferStrategy.OFFER
)
public class MyProxy extends MyProxyBase { }
```

Attribute `proxyOfferStrategy` selects the publication primitive:

| Value | Generated abstract method contract |
|---|---|
| `OFFER` | The generated `offer` implementation is handed the encoded buffer and publishes with `offer` semantics. |
| `TRY_CLAIM` | Generated abstract methods `tryClaim`, `isTryClaimSuccessful`, `claimedBuffer`, `claimedOffset`, `commit`. |

`TRY_CLAIM` encodes straight into the claimed region, which is the zero-copy path.

### 2.3 `@SbeMessage`

Marks a handler method as the consumer of a named SBE message, and a proxy method as the
encoder of one. The value is the fully qualified SBE message type.

The handler method takes either the SBE fields as parameters or a single domain event from a
`@DomainFactory`:

```java
public class Participants
{
    @SbeMessage("com.example.sbe.AddParticipantCommand")
    public void addParticipant(long participantId, long correlationId, String name) { }

    @SbeMessage("com.example.sbe.CreateParticipantEvent")
    public void onCreateParticipant(@SbePath(SbePath.SELF) ParticipantCreatedEvent event) { }
}
```

### 2.4 `@DomainFactory`

Marks a constructor, instance method, static method, or single-constructor type as the
conversion for an SBE type or message. The executable's parameters correspond to the SBE
fields (adjusted by `@SbePath`); fields may be dropped when the domain does not need them.

```java
@DomainFactory("com.example.sbe.ParticipantEvent")
public record ParticipantCreatedEvent(long participantId, String name) { }

@DomainFactory("com.example.sbe.AuctionEvent")
public static AuctionCreatedEvent createAuction(long auctionId, String description) { }
```

Only factories visible and exposed through `@UseElementsFromPackage` are used.

### 2.5 `@ValueConverter`

A single-parameter, non-void method usable as a type conversion in either direction. Adapter
direction: input is the default SBE representation type for the field, output is the domain
parameter type. Proxy direction: input is the domain accessor return type, output is the
default SBE representation type.

```java
public class TimestampConverter
{
    @ValueConverter
    public static Instant toInstant(long timestamp) { return Instant.ofEpochMilli(timestamp); }

    @ValueConverter
    public static long toLong(Instant instant) { return instant.toEpochMilli(); }
}
```

### 2.6 `@DataViewFactory`

Marks a no-argument constructor, method, static method, or single-constructor type returning
a reusable view object over underlying SBE bytes (Agrona's `AsciiSequenceView`,
`UnsafeBuffer`, or a custom type).

Used by adapters when the target parameter type matches the view type and the SBE path is an
array or var-length data; the generated code calls
`void wrap(DirectBuffer buffer, int offset, int length)` on the view.

Used by proxies when the view type either is a `DirectBuffer` subclass whose data is
`0..capacity()`, or exposes `DirectBuffer buffer()`, `int offset()`, `int length()`.

`charset` narrows a factory to fields with a matching character set:

```java
@DataViewFactory
public static UnsafeBuffer createByteSequenceView() { return new UnsafeBuffer(); }

@DataViewFactory(charset = "US-ASCII")
public static AsciiSequenceView createAsciiSequenceView() { return new AsciiSequenceView(); }
```

### 2.7 `@SbePath`

A dot-separated path to a field inside the message or a composite, relative to the current
mapping context. Unannotated parameters fall back to the parameter name as the path.

```java
@DomainFactory("com.example.sbe.MyMessage")
public DomainEvent createEvent(
    @SbePath("someComposite.timestamp") long timestamp,
    @SbePath("anotherComposite.value") double value,
    @SbePath("someSet.myFlag") boolean myFlag) { }
```

### 2.8 `@SbePath(SbePath.SELF)`

Pins the parameter's context to the enclosing `@DomainFactory`/`@SbeMessage` context, so a
whole message maps to one domain type. Also the way to model structure that the SBE schema
cannot express — composites cannot change shape over versions:

```java
@DomainFactory("com.example.sbe.MyMessage")
public record Foo(int bar, @SbePath(SbePath.SELF) Baz baz) { }

@DomainFactory("com.example.sbe.MyMessage")
public record Baz(@SbePath("bazFoo") int foo, @SbePath("bazBar") int bar) { }
```

```xml
<sbe:message name="MyMessage" id="1">
    <field name="bar" id="1" type="int32"/>
    <field name="bazFoo" id="2" type="int32"/>
    <field name="bazBar" id="3" type="int32" sinceVersion="2"/>
</sbe:message>
```

`bar` and `bazFoo` share an offset; `SELF` lets one `Baz` be built from both.

### 2.9 `@SbeEnumCaseName`

Maps a domain enum constant to an SBE valid value. Constants without it map by name.

```java
public enum DomainStatus
{
    @SbeEnumCaseName("A") ACTIVE,
    @SbeEnumCaseName("I") INACTIVE,
    @SbeEnumCaseName("P") PENDING
}
```

Adapters also generate `map<Enum>NullVal()` and `map<Enum>Unknown()` for the absent and
unrecognised cases.

### 2.10 `@UseElementsFromPackage`

Opts a package's `@DomainFactory`, `@ValueConverter`, and `@DataViewFactory` into generation
for the annotated class. Repeatable. Nothing outside the exposed set is used, which is how
the generator avoids binding to unrelated helpers on the classpath.

```java
@GenerateAdapterBaseClass(className = "MyAdapterBase", handlerClasses = {MyHandler.class}, returnType = void.class)
@UseElementsFromPackage("com.example.foo")
@UseElementsFromPackage("com.example.bar")
public class MyAdapter extends MyAdapterBase { }
```

## 3. Parameter mapping precedence

Adapters, in order:

1. `@SbePath` on the parameter.
2. Parameter name matched to an SBE field name.

Proxies, in order:

1. `@SbePath` on the parameter or accessor method.
2. Parameter or accessor name (minus a `get` prefix) matched to an SBE field name.

Type conversion then applies per SBE type:

| SBE type | Adapter | Proxy |
|---|---|---|
| message, composite | `@DomainFactory` whose return type matches the parameter | domain → composite naming |
| block field | `@ValueConverter` matching the parameter type | `@ValueConverter` from the accessor type |
| array field, var-length data | data view from `@DataViewFactory` matching the parameter type | data view matching the parameter type |
| array/data with charset | view's `charset` must equal the field's charset | same |
| enum | direct when names or `@SbeEnumCaseName` map | same |
| matching default representation type | used as-is | used as-is |

Ambiguity (two applicable conversions) is a compile error. When both a converter and an
identity match exist, the matching default representation is used.

Anything unmappable becomes an abstract method for the user to fill in, in both directions:

```java
protected abstract SomeType supplyUnmappedParameter(SomeSbeMessageDecoder decoder);
protected abstract MyListType mapRepeatingGroup(SomeSbeMessageDecoder decoder);

protected abstract SomeType supplyUnmappedParameter(SomeProxyMethodParameter parameter);
protected abstract void mapRepeatingGroup(SomeSbeMessageEncoder encoder, SomeProxyMethodParameter parameter);
```

Contract notes for those methods:

- The caller owns decoder positioning: rewind and skip fields to restore order.
- The decoder may **not** be at the start of the message.

## 4. Default representation types

The mapping identity for each SBE type. `null`-terminated means a null character set.

| SBE type | Representation |
|---|---|
| `char` | `byte` |
| `char[n]`, null-terminated | `byte[]` |
| `char[n]`, non-null | `String` |
| `int8` | `byte` |
| `int8[n]` | `byte[]` |
| `uint8` | `short` |
| `uint8[n]` | `short[]` |
| `int16` | `short` |
| `int16[n]` | `short[]` |
| `uint16` | `int` |
| `uint16[n]` | `int[]` |
| `int32` | `int` |
| `int32[n]` | `int[]` |
| `uint32` | `long` |
| `uint32[n]` | `long[]` |
| `int64` | `long` |
| `int64[n]` | `long[]` |
| `uint64` | `long` |
| `uint64[n]` | `long[]` |
| `float32` | `float` |
| `float32[n]` | `float[]` |
| `float64` | `double` |
| `float64[n]` | `double[]` |
| `data`, null-terminated | `byte[]` |
| `data`, non-null | `String` |

`uint8`/`int8` widen to signed/unsigned-preserving wider types; `uint32` and `uint64` land
in `long` because Java has no unsigned form. Widen-then-truncate must be lossless for all
valid schema values.

## 5. Generated return handling

When a handler returns a type other than the adapter's `returnType`, an abstract mapper is
generated:

```java
@Override
protected ControlledFragmentHandler.Action mapHandlerResult(boolean handlerResult)
{
    return handlerResult ? ControlledFragmentHandler.Action.CONTINUE : ControlledFragmentHandler.Action.ABORT;
}
```

`true` continues, `false` aborts — the backpressure mapping. A `defaultResult` abstract
method accompanies it.

## 6. Sample semantics

Two sample families show the intended shapes:

- **Domain event** (`OFFER` proxy, `ControlledFragmentHandler.Action` return): application
  messages from a stream; proxy publishes with `offer`.
- **Parameters** (`TRY_CLAIM` proxy, `ControlledMessageHandler.Action` return): direct
  encoding into a claimed region, e.g. an Agrona `RingBuffer`, with
  `checkFieldValuesAreInRange = false` and `preventBufferOverruns = false` because the
  buffer is already bounded.

Sample conventions worth copying: a `AsciiSequenceView` for fixed-width ASCII, a
`@DomainFactory` record for a composite, `@SbeEnumCaseName` for renamed enum constants, a
`@ValueConverter` pair for timestamps, and hand-written `map*To*Mantissa`/`map*To*Exponent`
pairs where no automatic conversion exists (e.g. `BigDecimal` over an
`int64`/`int8` composite).

## 7. Rust port plan

A proc-macro crate `crates/sbe-domain-mapper`:

- `#[derive(SbeDomain)]`/`#[generate_adapter_base]` and
  `#[generate_proxy_base(offer_strategy = Offer | TryClaim)]` mirroring the two base-class
  attributes.
- `#[sbe_message("...")]`, `#[domain_factory("...")]`, `#[value_converter]`,
  `#[data_view_factory(charset = "...")]`, `#[sbe_path("...")]`, `#[sbe_path(SELF)]`,
  `#[sbe_enum_case_name("X")]`, `#[use_elements_from_package("...")]`.
- Schema manifest parsing plus the message lookup, run at proc-macro expansion so a missing
  message is a compile error.
- Emit `trait`-based output instead of base classes: `SbeAdapter` / `SbeProxy` traits with
  required methods for the unmapped and return-mapping cases; `default fn` bodies for
  everything derivable.

Rust-specific translation:

| Java default | Rust representative |
|---|---|
| `byte` | `i8` |
| `byte[]` | `&[u8]` |
| `String` | `&str` |
| `short` / `short[]` | `i16` / `&[i16]` |
| `int` / `int[]` | `i32` / `&[i32]` |
| `long` / `long[]` | `i64` / `&[i64]` |
| `float` / `double` | `f32` / `f64` |
| `uint8` | `u8` |
| `uint32`, `uint64` | `u32`, `u64` |

Rust can hold true unsigned widths, so unlike Java there is no widen-truncate hazard — but
the **schema-driven** ranges still have to be validated, and the on-wire widths still match.

Lifetime note: a `&str`/`&[u8]` parameter borrows the message buffer, which is the same
lifetime constraint as a view. Where the domain needs ownership, a `@DomainFactory`-style
value conversion is the escape hatch, exactly as in Java.

Data view equivalent: a `DataView` trait with
`fn wrap(&mut self, buffer: &[u8], offset: usize, len: usize)` for adapter direction and
`fn as_slice(&self) -> &[u8]` for proxy direction, superseding the two Java proxy shapes.

## 8. Verification checklist

- [ ] Manifest paths are relative to `src/main/resources`.
- [ ] Missing message is a compile error naming the message.
- [ ] `SbePath` beats parameter name; name fallback only when unannotated.
- [ ] `get` prefix stripped for proxy accessor matching.
- [ ] Ambiguity is a compile error.
- [ ] Identity conversion wins over a converter when both apply.
- [ ] Unmapped parameter and repeating group produce abstract methods, not silent defaults.
- [ ] Unmapped/short-return produces `mapHandlerResult` + `defaultResult`.
- [ ] Enum null and unknown abstract methods are generated.
- [ ] `charset` mismatch between factory and field excludes the factory.
- [ ] Only `@UseElementsFromPackage`-exposed elements are used.
- [ ] `checkFieldValuesAreInRange` and `preventBufferOverruns` default to `true`.
- [ ] `TRY_CLAIM` emits the five claim methods; `OFFER` does not.
- [ ] `SbePath(SELF)` shares an offset with the enclosing context field.
