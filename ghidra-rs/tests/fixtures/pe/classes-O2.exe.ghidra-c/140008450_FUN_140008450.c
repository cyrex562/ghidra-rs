
int FUN_140008450(byte *param_1,ulonglong param_2,ulonglong param_3,longlong param_4)

{
  byte bVar1;
  int iVar2;
  ulonglong uVar3;
  byte *pbVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  longlong lVar7;
  bool bVar8;
  
  uVar6 = param_3;
  lVar7 = param_4;
  uVar3 = FUN_14000f200(param_4);
  bVar1 = *param_1;
  if ((bVar1 & 1) == 0) {
    uVar5 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar5 = *(ulonglong *)(param_1 + 8);
  }
  if ((uVar3 == 0xffffffffffffffff) || (bVar8 = uVar5 < param_2, uVar5 = uVar5 - param_2, bVar8)) {
                    /* WARNING: Subroutine does not return */
    FUN_140006930(param_1,uVar5,uVar6,lVar7);
  }
  if (uVar5 < param_3) {
    param_3 = uVar5;
  }
  if ((bVar1 & 1) == 0) {
    pbVar4 = param_1 + 1;
  }
  else {
    pbVar4 = *(byte **)(param_1 + 0x10);
  }
  uVar6 = param_3;
  if (uVar3 < param_3) {
    uVar6 = uVar3;
  }
  iVar2 = FUN_14000f250((longlong)(pbVar4 + param_2),param_4,uVar6);
  if (iVar2 == 0) {
    iVar2 = (int)(char)((uVar3 < param_3) - (param_3 < uVar3));
  }
  return iVar2;
}

