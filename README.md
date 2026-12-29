<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/header-dark.svg">
  <img src=".github/header-light.svg" alt="bds-packet-dumper" height="140">
</picture>

Dumps every Minecraft: Bedrock packet and enum from the official Linux server

[![Discord](https://img.shields.io/discord/1568071670097518763?label=discord&logo=discord&logoColor=white&color=5865F2)](https://discord.gg/Fbmc69Gqr7)

</div>

For when Mojang's [protocol docs](https://github.com/Mojang/bedrock-protocol-docs) are late, or when you need the
enum numbers they leave out. It also compares two versions. About 2.5 minutes per version.

```shell
python -m venv .venv
.venv/bin/pip install -r requirements.txt     # Windows: .venv\Scripts\pip
.venv/bin/python dumper/update.py             # latest release; --preview for the preview
```

The result is in `work/<version>/dump/`. Never commit it: it comes from Mojang's files.

## More

- [Output files, single steps, how it works and accuracy](docs/README.md)
- [Contributing](https://github.com/helix-bedrock/.github/blob/main/CONTRIBUTING.md) and [AI policy](https://github.com/helix-bedrock/.github/blob/main/AI_POLICY.md)

## License

MIT. See [LICENSE](LICENSE).
