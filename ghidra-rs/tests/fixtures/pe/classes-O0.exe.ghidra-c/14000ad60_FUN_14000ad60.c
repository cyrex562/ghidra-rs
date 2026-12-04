
int FUN_14000ad60(byte *param_1,longlong param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar4;
  byte *pbVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  
  lVar3 = param_2;
  lVar4 = param_2;
  uVar2 = FUN_140011c10(param_2);
  if (uVar2 == 0xffffffffffffffff) {
                    /* WARNING: Subroutine does not return */
    FUN_140009340(lVar3,lVar4,param_3,param_4);
  }
  if ((*param_1 & 1) == 0) {
    uVar7 = (ulonglong)(*param_1 >> 1);
    pbVar5 = param_1 + 1;
  }
  else {
    uVar7 = *(ulonglong *)(param_1 + 8);
    pbVar5 = *(byte **)(param_1 + 0x10);
  }
  uVar6 = uVar7;
  if (uVar2 < uVar7) {
    uVar6 = uVar2;
  }
  iVar1 = FUN_140011c60((longlong)pbVar5,param_2,uVar6);
  if (iVar1 == 0) {
    iVar1 = (int)(char)((uVar2 < uVar7) - (uVar7 < uVar2));
  }
  return iVar1;
}

