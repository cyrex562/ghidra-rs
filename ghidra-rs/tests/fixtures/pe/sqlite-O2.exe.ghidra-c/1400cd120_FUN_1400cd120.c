
void FUN_1400cd120(longlong *param_1,uint param_2,undefined8 *param_3)

{
  double dVar1;
  bool bVar2;
  int iVar3;
  int iVar4;
  undefined7 extraout_var;
  uint uVar5;
  ulonglong uVar6;
  int *piVar7;
  undefined8 local_b8 [14];
  ulonglong local_48;
  undefined8 uStack_40;
  int local_38 [6];
  undefined8 uStack_20;
  
  bVar2 = FUN_1400cdd60(param_1,param_2,param_3,&local_48);
  if ((int)CONCAT71(extraout_var,bVar2) != 0) {
    return;
  }
  if (uStack_20._2_1_ == '\0') {
    if ((char)uStack_20 == '\0') {
      piVar7 = local_38;
      uStack_40 = 0x1000007d0;
      iVar4 = 1;
    }
    else {
      if (0x1a6401072fdff < local_48) {
        local_38[4] = 0;
        local_38[5] = 0;
        local_38[0] = 0;
        local_38[1] = 0;
        local_38[2] = 0;
        local_38[3] = 0;
        local_48 = 0;
        uStack_40 = 0;
        uStack_20 = 0x1000000000000;
        goto LAB_1400cd28d;
      }
      uVar6 = (local_48 + 43200000) / 86400000;
      iVar3 = (int)(((double)uVar6 + -1867216.25) / 36524.25);
      iVar4 = iVar3 + 3;
      if (-1 < iVar3) {
        iVar4 = iVar3;
      }
      iVar4 = ((iVar3 + (int)uVar6) - (iVar4 >> 2)) + 0x5f5;
      uVar5 = (uint)(((double)iVar4 + -122.1) / 365.25);
      iVar4 = iVar4 - ((uVar5 & 0x7fff) * 0x8ead) / 100;
      dVar1 = (double)iVar4 / 30.6001;
      iVar3 = (int)dVar1;
      piVar7 = (int *)&uStack_40;
      local_38[0] = iVar4 - (int)((double)(int)dVar1 * 30.6001);
      iVar3 = (-(uint)(iVar3 < 0xe) | 0xfffffff3) + iVar3;
      uStack_40 = CONCAT44(iVar3,(int)uStack_40);
      iVar4 = (2 < iVar3 ^ 0xffffed95) + uVar5;
    }
    *piVar7 = iVar4;
    uStack_20._0_3_ = CONCAT12(1,(undefined2)uStack_20);
  }
LAB_1400cd28d:
  FUN_140005f30(100,(longlong)local_b8,(undefined1 (*) [16])"%04d-%02d-%02d",
                (double)(uStack_40 & 0xffffffff));
  FUN_14000d700(param_1,local_b8,-1,'\x01',(undefined *)0xffffffffffffffff);
  return;
}

