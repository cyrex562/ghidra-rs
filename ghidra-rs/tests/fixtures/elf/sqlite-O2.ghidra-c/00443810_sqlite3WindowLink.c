
void sqlite3WindowLink(long param_1,long param_2)

{
  long lVar1;
  int iVar2;
  
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x70) != 0) {
      iVar2 = sqlite3WindowCompare(0,*(long *)(param_1 + 0x70),param_2,0);
      lVar1 = *(long *)(param_1 + 0x70);
      if (iVar2 == 0) {
        *(long *)(param_2 + 0x40) = lVar1;
        if (lVar1 != 0) {
          *(long *)(lVar1 + 0x38) = param_2 + 0x40;
        }
        *(long *)(param_1 + 0x70) = param_2;
        *(long *)(param_2 + 0x38) = param_1 + 0x70;
      }
      else {
        iVar2 = sqlite3ExprListCompare
                          (*(undefined8 *)(param_2 + 0x10),*(undefined8 *)(lVar1 + 0x10),0xffffffff)
        ;
        if (iVar2 != 0) {
          *(uint *)(param_1 + 4) = *(uint *)(param_1 + 4) | 0x2000000;
        }
      }
      return;
    }
    *(undefined8 *)(param_2 + 0x40) = 0;
    *(long *)(param_1 + 0x70) = param_2;
    *(long *)(param_2 + 0x38) = param_1 + 0x70;
  }
  return;
}

