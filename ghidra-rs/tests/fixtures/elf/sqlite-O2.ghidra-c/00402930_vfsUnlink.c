
void vfsUnlink(long param_1)

{
  long lVar1;
  long lVar2;
  
  if (param_1 != 0) {
    if (vfsList == param_1) {
      vfsList = *(undefined8 *)(vfsList + 0x10);
      return;
    }
    lVar1 = vfsList;
    if (vfsList == 0) {
      return;
    }
    while (lVar2 = lVar1, lVar1 = *(long *)(lVar2 + 0x10), lVar1 != 0) {
      if (lVar1 == param_1) {
        *(undefined8 *)(lVar2 + 0x10) = *(undefined8 *)(lVar1 + 0x10);
        return;
      }
    }
  }
  return;
}

