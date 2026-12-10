#ifndef AERON_SELECTOR_WRAPPER_H
#define AERON_SELECTOR_WRAPPER_H

#include "aeron_selector.h"
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace aeron::selector
{

class SelectorClient
{
public:
    SelectorClient(const void *aeronHandle, const std::string &daemonAddr)
    {
        if (aeron_selector_connect_raw(&handle_, aeronHandle, daemonAddr.c_str()) < 0)
        {
            throw std::runtime_error(aeron_selector_errmsg());
        }
    }

    ~SelectorClient()
    {
        close();
    }

    SelectorClient(const SelectorClient &) = delete;
    SelectorClient &operator=(const SelectorClient &) = delete;

    void registerSubscription(const void *subscriptionHandle, const char *resolvedChannelOverride = nullptr)
    {
        if (aeron_selector_register_subscription_raw(handle_, subscriptionHandle, resolvedChannelOverride) < 0)
        {
            throw std::runtime_error(aeron_selector_errmsg());
        }
    }

    void registerSubscription(std::int64_t registrationId, std::int32_t streamId, const std::string &channel)
    {
        if (aeron_selector_register_subscription_by_id(handle_, registrationId, streamId, channel.c_str()) < 0)
        {
            throw std::runtime_error(aeron_selector_errmsg());
        }
    }

    void unregisterSubscription(const void *subscriptionHandle)
    {
        if (aeron_selector_unregister_subscription(handle_, subscriptionHandle) < 0)
        {
            throw std::runtime_error(aeron_selector_errmsg());
        }
    }

    void unregisterSubscriptionById(std::int64_t registrationId)
    {
        if (aeron_selector_unregister_subscription_raw(handle_, registrationId) < 0)
        {
            throw std::runtime_error(aeron_selector_errmsg());
        }
    }

    std::size_t awaitReady(std::uint64_t timeoutNs)
    {
        const auto rc = aeron_selector_await_ready(handle_, timeoutNs);
        if (rc < 0)
        {
            throw std::runtime_error(aeron_selector_errmsg());
        }
        return static_cast<std::size_t>(rc);
    }

    std::size_t readyCount() const
    {
        return aeron_selector_ready_count(handle_);
    }

    std::int64_t readyIdAt(std::size_t index) const
    {
        std::int64_t id = 0;
        if (aeron_selector_ready_id_at_out(handle_, index, &id) != 0)
        {
            throw std::runtime_error(aeron_selector_errmsg());
        }
        return id;
    }

    std::vector<std::int64_t> readyIds() const
    {
        const auto count = readyCount();
        std::vector<std::int64_t> ids;
        ids.reserve(count);
        for (std::size_t i = 0; i < count; ++i)
        {
            ids.push_back(readyIdAt(i));
        }
        return ids;
    }

    void close()
    {
        if (handle_ != nullptr)
        {
            const int rc = aeron_selector_close(handle_);
            if (rc == 0 || rc == -2)
            {
                handle_ = nullptr;
            }
        }
    }

private:
    aeron_selector_t *handle_ = nullptr;
};

} // namespace aeron::selector

#endif
