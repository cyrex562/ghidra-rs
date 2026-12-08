
int FUN_140001780(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  longlong lVar6;
  int local_48;
  int local_44;
  longlong local_28 [2];
  longlong local_18 [3];
  
  FUN_140003180(local_28,8);
  FUN_1400031f0(local_18,4);
  for (local_48 = 0; local_48 < param_1 + 5; local_48 = local_48 + 1) {
    FUN_140004dd0(local_28,local_48 * 3);
  }
  for (local_44 = 0; local_44 < 6; local_44 = local_44 + 1) {
    FUN_140004e20(local_18,(longlong)local_44 << 0x21);
  }
  iVar1 = FUN_140004d70(local_28);
  iVar2 = FUN_140004d70(local_28);
  iVar3 = FUN_140004f00(local_28);
  iVar4 = FUN_140004eb0((longlong)local_28);
  lVar6 = FUN_140004f60(local_18);
  iVar5 = FUN_140004eb0((longlong)local_18);
  FUN_140003910(local_18);
  FUN_140003910(local_28);
  return iVar3 + iVar1 + iVar2 + iVar4 + (int)((ulonglong)lVar6 >> 0x20) + iVar5;
}

