
bool sqlite3IndexAffinityOk(long param_1,char param_2)

{
  byte bVar1;
  byte bVar2;
  long lVar3;
  
  bVar1 = sqlite3ExprAffinity(*(undefined8 *)(param_1 + 0x10));
  lVar3 = *(long *)(param_1 + 0x18);
  if (lVar3 == 0) {
    if ((*(byte *)(param_1 + 5) & 8) != 0) {
      lVar3 = *(long *)(*(long *)(*(long *)(param_1 + 0x20) + 0x20) + 8);
      goto LAB_00413b1e;
    }
    if (bVar1 == 0) {
      return true;
    }
  }
  else {
LAB_00413b1e:
    bVar2 = sqlite3ExprAffinity(lVar3);
    if (('@' < (char)bVar2) && ('@' < (char)bVar1)) {
      if (((char)bVar2 < 'C') && ((char)bVar1 < 'C')) {
        return true;
      }
      goto LAB_00413b52;
    }
    bVar1 = bVar1 | 0x40;
    if ('@' < (char)bVar2) {
      bVar1 = bVar2;
    }
  }
  if ((char)bVar1 < 'B') {
    return true;
  }
  if (bVar1 == 0x42) {
    return param_2 == 'B';
  }
LAB_00413b52:
  return 'B' < param_2;
}

