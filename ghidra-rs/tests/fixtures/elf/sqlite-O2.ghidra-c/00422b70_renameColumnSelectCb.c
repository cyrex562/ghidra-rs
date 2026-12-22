
undefined8 renameColumnSelectCb(undefined8 param_1,long param_2)

{
  if ((*(ushort *)(param_2 + 6) & 0x420) == 0) {
    renameWalkWith_isra_0(param_1,*(undefined8 *)(param_2 + 0x68));
    return 0;
  }
  return 1;
}

