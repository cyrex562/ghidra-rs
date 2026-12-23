
bool FUN_1400a4840(longlong param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  char cVar1;
  byte bVar2;
  uint *puVar3;
  byte bVar4;
  
  cVar1 = (char)param_2;
  puVar3 = FUN_14007bd30(*(char **)(param_1 + 0x10),param_2,param_3,param_4);
  bVar4 = (byte)puVar3;
  if (*(char **)(param_1 + 0x18) == (char *)0x0) {
    if ((*(byte *)(param_1 + 5) & 8) != 0) {
      puVar3 = FUN_14007bd30(*(char **)(*(longlong *)(*(longlong *)(param_1 + 0x20) + 0x20) + 8),
                             param_2,param_3,param_4);
      bVar2 = (byte)puVar3;
      if (('@' < (char)bVar4) && ('@' < (char)bVar2)) {
        if ((bVar4 < 0x43) && (bVar2 < 0x43)) {
          return true;
        }
        goto LAB_1400a48e9;
      }
      goto LAB_1400a48c7;
    }
    if (bVar4 == 0) {
      return true;
    }
  }
  else {
    puVar3 = FUN_14007bd30(*(char **)(param_1 + 0x18),param_2,param_3,param_4);
    bVar2 = (byte)puVar3;
    if ('@' < (char)bVar4 && '@' < (char)bVar2) {
      if (bVar4 < 0x43 && bVar2 < 0x43) {
        return true;
      }
      goto LAB_1400a48e9;
    }
LAB_1400a48c7:
    if ((char)bVar2 < 'A') {
      bVar2 = bVar4;
    }
    bVar4 = bVar2 | 0x40;
  }
  if ((char)bVar4 < 'B') {
    return true;
  }
  if (bVar4 == 0x42) {
    return cVar1 == 'B';
  }
LAB_1400a48e9:
  return 'B' < cVar1;
}

