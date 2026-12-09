#ifndef AERON_SELECTOR_WRAPPER_H
#define AERON_SELECTOR_WRAPPER_H

#include "aeron_selector.h"
#include <cstdint>
#include <stdexcept>
#include <string>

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

    std::size_t awaitReady(std::uint64_t timeoutNs)
    {
        const auto rc = aeron_selector_await_ready(handle_, timeoutNs);
        if (rc < 0)
        {
            throw std::runtime_error(aeron_selector_errmsg());
        }
        return static_cast<std::size_t>(rc);
    }

    void close()
    {
        if (handle_ != nullptr)
        {
            aeron_selector_close(handle_);
            handle_ = nullptr;
        }
    }

private:
    aeron_selector_t *handle_ = nullptr;
};

} // namespace aeron::selector

#endif
