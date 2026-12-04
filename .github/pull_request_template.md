## Summary

- What changed?
- Why is this needed?

## Risk / Impact

- Networking/TLS/proxy impact:
- Backward compatibility considerations:

## Validation

- [ ] `unittest` suite passes
- [ ] Coverage still at 100% over `core/` and `chemistry/`
- [ ] Ruff / Black / Mypy gates pass
- [ ] `requirements.lock` regenerated (only if `requirements.in` changed)
- [ ] CLI smoke check

Commands used:

```bash
coverage run --source=core,chemistry -m unittest discover -s tests -v
coverage report -m --fail-under=100
ruff check core chemistry evilwaf.py --select F,E9
python evilwaf.py -h
```

## Related

- Issue(s):
- Security considerations:
