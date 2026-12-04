
int FUN_1400083d0(byte *param_1,ulonglong param_2,ulonglong param_3,longlong param_4,
                 ulonglong param_5)

{
  byte bVar1;
  int iVar2;
  byte *pbVar3;
  ulonglong uVar4;
  bool bVar5;
  
  bVar1 = *param_1;
  if ((bVar1 & 1) == 0) {
    uVar4 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar4 = *(ulonglong *)(param_1 + 8);
  }
  if ((param_5 == 0xffffffffffffffff) || (bVar5 = uVar4 < param_2, uVar4 = uVar4 - param_2, bVar5))
  {
                    /* WARNING: Subroutine does not return */
    FUN_140006930(param_1,param_2,uVar4,param_4);
  }
  if (uVar4 < param_3) {
    param_3 = uVar4;
  }
  if ((bVar1 & 1) == 0) {
    pbVar3 = param_1 + 1;
  }
  else {
    pbVar3 = *(byte **)(param_1 + 0x10);
  }
  uVar4 = param_3;
  if (param_5 < param_3) {
    uVar4 = param_5;
  }
  iVar2 = FUN_14000f250((longlong)(pbVar3 + param_2),param_4,uVar4);
  if (iVar2 == 0) {
    iVar2 = (int)(char)((param_5 < param_3) - (param_3 < param_5));
  }
  return iVar2;
}

