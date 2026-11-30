# Go error handling

Assign function errors before checking them; do not combine assignment and
the `if` condition. When `err` already exists, use:

```go
err = myfunc()
if err != nil {
    return err
}
```
