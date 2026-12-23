
void codeApplyAffinity(long param_1,int param_2,uint param_3,byte *param_4)

{
  bool bVar1;
  uint uVar2;
  ulong uVar3;
  
  if ((param_4 != (byte *)0x0) && (0 < (int)param_3)) {
    do {
      if (0x41 < *param_4) {
        if (1 < param_3) goto LAB_010d0f00;
        goto LAB_010d0f1c;
      }
      uVar2 = param_3 - 1;
      param_2 = param_2 + 1;
      param_4 = param_4 + 1;
      bVar1 = 0 < (int)param_3;
      param_3 = uVar2;
    } while (uVar2 != 0 && bVar1);
  }
  return;
  while (bVar1 = 2 < (int)param_3, param_3 = param_3 - 1, bVar1) {
LAB_010d0f00:
    uVar3 = (ulong)param_3;
    if (0x41 < param_4[uVar3 - 1]) goto LAB_010d0f20;
  }
LAB_010d0f1c:
  uVar3 = 1;
LAB_010d0f20:
  sqlite3VdbeAddOp4(*(undefined8 *)(param_1 + 0x10),0x5e,param_2,uVar3,0,param_4,uVar3);
  return;
}

