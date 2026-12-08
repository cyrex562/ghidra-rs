
undefined4 __cdecl FUN_00401100(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  
  iVar1 = FUN_00401000(param_1,2);
  iVar2 = FUN_00401010((void *)(param_1 + 4),param_1 + 4);
  iVar3 = FUN_00401050(FUN_00401040,param_1);
  iVar4 = FUN_00401060(param_1);
  uVar5 = iVar1 + iVar2 + iVar3 + iVar4;
  FUN_004011c0(s_sum__d_00403010,(char)uVar5);
  if (100000 < (int)uVar5) {
    FUN_004010d0(uVar5 & 0xff);
  }
  return 0;
}

