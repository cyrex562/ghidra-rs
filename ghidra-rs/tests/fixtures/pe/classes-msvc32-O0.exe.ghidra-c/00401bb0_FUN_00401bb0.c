
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

uint __cdecl FUN_00401bb0(uint param_1)

{
  undefined1 uVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  CTraceSnapshot local_58 [28];
  uint local_3c;
  uint local_38;
  int local_34;
  uint local_30;
  undefined4 local_2c [6];
  uint local_14;
  void *local_10;
  undefined1 *puStack_c;
  int local_8;
  
  local_8 = 0xffffffff;
  puStack_c = &LAB_0040568e;
  local_10 = ExceptionList;
  local_14 = DAT_00408000 ^ (uint)(local_2c + 10);
  ExceptionList = &local_10;
  local_30 = param_1;
  local_34 = param_1 + 10;
  FUN_00401320(&local_30,&local_34);
  FUN_00402e90(local_58,param_1,param_1 + 1);
  local_8 = 0;
  FUN_00401a20(local_2c,param_1);
  local_8._0_1_ = 1;
  iVar2 = FUN_00401470(param_1);
  iVar3 = FUN_004016c0(param_1);
  iVar4 = FUN_004017e0(param_1);
  iVar5 = FUN_00401870(param_1);
  iVar6 = FUN_00401910(param_1);
  iVar7 = FUN_00401950(param_1);
  iVar8 = FUN_00401270(param_1 + 3);
  iVar9 = FUN_00401350(param_1);
  iVar10 = FUN_00401ae0(param_1);
  iVar11 = FUN_004044c0((int *)local_58);
  iVar3 = (iVar11 + iVar2 + iVar3 + iVar4 + iVar5 + iVar6 + iVar7 + iVar8 + iVar9 + iVar10 +
                    local_30) - local_34;
  iVar2 = FUN_00404350((int)local_2c);
  local_38 = iVar3 + iVar2;
  FUN_00404090();
  uVar1 = FUN_00403f40(local_2c);
  FUN_00404560("%s total=%d live=%d\n",uVar1);
  local_3c = local_38 & 0x7f;
  local_8 = (uint)local_8._1_3_ << 8;
  FUN_00403240(local_2c);
  local_8 = 0xffffffff;
  CTraceSnapshot::~CTraceSnapshot(local_58);
  ExceptionList = local_10;
  return local_3c;
}

