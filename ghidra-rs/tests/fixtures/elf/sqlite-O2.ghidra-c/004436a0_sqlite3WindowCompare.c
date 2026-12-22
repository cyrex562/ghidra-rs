
ulong sqlite3WindowCompare(undefined8 param_1,long param_2,long param_3,int param_4)

{
  long lVar1;
  long lVar2;
  int iVar3;
  ulong uVar4;
  
  if ((((param_2 == 0) || (param_3 == 0)) ||
      (*(char *)(param_2 + 0x20) != *(char *)(param_3 + 0x20))) ||
     (((*(char *)(param_2 + 0x21) != *(char *)(param_3 + 0x21) ||
       (*(char *)(param_2 + 0x22) != *(char *)(param_3 + 0x22))) ||
      (*(char *)(param_2 + 0x24) != *(char *)(param_3 + 0x24))))) {
    return 1;
  }
  if ((*(long *)(param_2 + 0x28) == 0) || (*(long *)(param_3 + 0x28) == 0)) {
    if (*(long *)(param_3 + 0x28) != *(long *)(param_2 + 0x28)) {
      return 1;
    }
  }
  else {
    iVar3 = sqlite3ExprCompare_part_0();
    if (iVar3 != 0) {
      return 1;
    }
  }
  lVar1 = *(long *)(param_2 + 0x30);
  lVar2 = *(long *)(param_3 + 0x30);
  if ((lVar1 == 0) || (lVar2 == 0)) {
    if (lVar2 != lVar1) {
      return 1;
    }
  }
  else {
    iVar3 = sqlite3ExprCompare_part_0(param_1,lVar1,lVar2,0xffffffff);
    if (iVar3 != 0) {
      return 1;
    }
  }
  uVar4 = sqlite3ExprListCompare
                    (*(undefined8 *)(param_2 + 0x10),*(undefined8 *)(param_3 + 0x10),0xffffffff);
  if ((((int)uVar4 == 0) &&
      (uVar4 = sqlite3ExprListCompare
                         (*(undefined8 *)(param_2 + 0x18),*(undefined8 *)(param_3 + 0x18),0xffffffff
                         ), (int)uVar4 == 0)) && (param_4 != 0)) {
    lVar1 = *(long *)(param_2 + 0x48);
    lVar2 = *(long *)(param_3 + 0x48);
    if ((lVar1 != 0) && (lVar2 != 0)) {
      uVar4 = sqlite3ExprCompare_part_0(param_1,lVar1,lVar2,0xffffffff);
      return uVar4;
    }
    uVar4 = (ulong)((uint)(lVar2 != lVar1) * 2);
  }
  return uVar4;
}

