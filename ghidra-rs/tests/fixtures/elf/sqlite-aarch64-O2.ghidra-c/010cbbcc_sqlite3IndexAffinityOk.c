
bool sqlite3IndexAffinityOk(long param_1,byte param_2)

{
  byte bVar1;
  byte bVar2;
  long lVar3;
  
  bVar1 = sqlite3ExprAffinity(*(undefined8 *)(param_1 + 0x10));
  lVar3 = *(long *)(param_1 + 0x18);
  if (lVar3 == 0) {
    if ((*(byte *)(param_1 + 5) >> 3 & 1) != 0) {
      lVar3 = *(long *)(*(long *)(*(long *)(param_1 + 0x20) + 0x20) + 8);
      goto LAB_010cbc20;
    }
    if (bVar1 == 0) {
      return true;
    }
  }
  else {
LAB_010cbc20:
    bVar2 = sqlite3ExprAffinity(lVar3);
    if ((0x40 < bVar1) && (0x40 < bVar2)) {
      if ((bVar1 < 0x43) && (bVar2 < 0x43)) {
        return true;
      }
      goto LAB_010cbc90;
    }
    if (0x40 < bVar2) {
      bVar1 = bVar2;
    }
    bVar1 = bVar1 | 0x40;
  }
  if (bVar1 < 0x42) {
    return true;
  }
  if (bVar1 == 0x42) {
    return param_2 == 0x42;
  }
LAB_010cbc90:
  return 0x42 < param_2;
}

