# libtcppunch

基于 libevent 的跨平台 TCP 打洞客户端库，提供 C API。库按地址族创建 context，支持 IPv4、IPv6 和由应用提供的日志回调。

## 构建和测试

```sh
git submodule update --init --recursive
cmake -S . -B build -DTCPPUNCH_BUILD_SHARED=OFF
cmake --build build
ctest --test-dir build --output-on-failure
```

公共接口见 `include/tcppunch/tcppunch.h`。创建 context 时需传入 libevent 的 `event_base`、地址族和回调；收到成功回调后，套接字所有权交给调用方。一个 context 的调用与回调须在其事件循环线程串行执行。

日志默认不输出；可通过 `tcppunch_context_set_log_callback` 设置回调，通过 `tcppunch_context_set_log_level` 设置 DEBUG、INFO、WARN、ERROR 或 OFF。回调中的消息仅在调用期间有效。

该库依赖兼容的会合服务，服务端源码不包含在本仓库中。
