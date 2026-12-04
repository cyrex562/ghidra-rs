
void FUN_140052dc0(longlong param_1,int param_2,int param_3,undefined4 param_4,int param_5)

{
  char cVar1;
  undefined8 *puVar2;
  uint uVar3;
  longlong lVar4;
  char *pcVar5;
  int iVar6;
  
  uVar3 = 0;
  if (9 < param_3) {
    uVar3 = param_3 + 8 >> 0x1f;
    uVar3 = -uVar3 ^ uVar3 >> 0x1f;
    iVar6 = 1;
    do {
      iVar6 = iVar6 * 2;
      uVar3 = uVar3 + 1;
    } while (iVar6 < (param_3 + 8) / 9);
  }
  puVar2 = FUN_140051ef0(uVar3);
  *(undefined4 *)(puVar2 + 3) = param_4;
  *(undefined4 *)((longlong)puVar2 + 0x14) = 1;
  if (param_2 < 10) {
    pcVar5 = (char *)(param_1 + param_5 + 9);
    iVar6 = param_3 + -9;
    if (iVar6 == 0 || param_3 < 9) {
      return;
    }
  }
  else {
    pcVar5 = (char *)(param_1 + 9);
    iVar6 = param_2 + -9;
    do {
      cVar1 = *pcVar5;
      pcVar5 = pcVar5 + 1;
      puVar2 = FUN_140052100(puVar2,10,cVar1 + -0x30);
      iVar6 = iVar6 + -1;
    } while (iVar6 != 0);
    pcVar5 = pcVar5 + param_5;
    iVar6 = param_3 - param_2;
    if (iVar6 == 0 || param_3 < param_2) {
      return;
    }
  }
  lVar4 = 0;
  do {
    puVar2 = FUN_140052100(puVar2,10,pcVar5[lVar4] + -0x30);
    lVar4 = lVar4 + 1;
  } while (iVar6 != (int)lVar4);
  return;
}

