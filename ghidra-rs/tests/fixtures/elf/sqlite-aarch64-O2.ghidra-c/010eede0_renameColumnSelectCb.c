
undefined8 renameColumnSelectCb(undefined8 param_1,long param_2)

{
  if ((*(ushort *)(param_2 + 6) & 0x420) == 0) {
    renameWalkWith();
    return 0;
  }
  return 1;
}

