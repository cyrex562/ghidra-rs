
void dateFunc(undefined8 param_1)

{
  int iVar1;
  int iVar2;
  ulong uVar3;
  ulong *puVar4;
  int iVar5;
  uint uVar6;
  int iVar7;
  undefined1 auStack_b4 [100];
  ulong local_50;
  undefined8 uStack_48;
  ulong local_40 [3];
  undefined8 local_28;
  
  iVar1 = isDate();
  if (iVar1 != 0) {
    return;
  }
  if (local_28._2_1_ == '\0') {
    if ((char)local_28 == '\0') {
      iVar1 = 1;
      iVar5 = 1;
      puVar4 = local_40;
      uStack_48 = 0x1000007d0;
    }
    else {
      if (0x1a6401072fdff < local_50) {
        iVar1 = 0;
        local_40[1] = 0;
        local_40[0] = 0;
        local_40[2] = 0;
        uStack_48 = 0;
        local_50 = 0;
        local_28 = 0x1000000000000;
        goto LAB_010f13bc;
      }
      uVar3 = (local_50 + 43200000) / 86400000;
      iVar5 = (int)(((double)uVar3 + -1867216.25) / 36524.25);
      iVar1 = iVar5 + 3;
      if (-1 < iVar5) {
        iVar1 = iVar5;
      }
      iVar2 = (((int)uVar3 + iVar5) - (iVar1 >> 2)) + 0x5f5;
      uVar6 = (uint)(((double)iVar2 + -122.1) / 365.25);
      iVar2 = iVar2 - ((uVar6 & 0x7fff) * 0x8ead) / 100;
      iVar7 = (int)((double)iVar2 / 30.6001);
      iVar1 = -0xd;
      if (iVar7 < 0xe) {
        iVar1 = -1;
      }
      iVar1 = iVar1 + iVar7;
      iVar5 = -0x126c;
      if (iVar1 < 3) {
        iVar5 = -0x126b;
      }
      iVar5 = iVar5 + uVar6;
      uStack_48 = CONCAT44(iVar1,(undefined4)uStack_48);
      local_40[0] = CONCAT44(local_40[0]._4_4_,iVar2 - (int)((double)iVar7 * 30.6001));
      puVar4 = &uStack_48;
    }
    *(int *)puVar4 = iVar5;
    local_28._0_3_ = CONCAT12(1,(undefined2)local_28);
  }
  else {
    iVar1 = uStack_48._4_4_;
  }
LAB_010f13bc:
  sqlite3_snprintf(100,auStack_b4,&DAT_01003e59,uStack_48 & 0xffffffff,iVar1,
                   local_40[0] & 0xffffffff);
  setResultStrOrError(param_1,auStack_b4,0xffffffff,1,0xffffffffffffffff);
  return;
}

