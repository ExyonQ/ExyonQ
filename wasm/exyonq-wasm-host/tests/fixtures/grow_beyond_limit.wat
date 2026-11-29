(module
  ;; NG-23: a plugin that tries to grow 4 MiB past a 1 MiB ceiling.
  ;; `memory.grow` returns -1 when the host limiter refuses; the trap turns
  ;; that into an observable invocation error instead of silent success.
  (memory (export "memory") 2)
  (func (export "exyonq_on_request_headers")
    (param i64 i32 i32 i32 i32) (result i32)
    (if (i32.eq (memory.grow (i32.const 64)) (i32.const -1))
      (then (unreachable)))
    i32.const 0)
)
