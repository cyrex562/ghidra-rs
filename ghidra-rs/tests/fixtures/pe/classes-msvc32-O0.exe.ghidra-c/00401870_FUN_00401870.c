
int __cdecl FUN_00401870(int param_1)

{
  undefined4 *puVar1;
  int iVar2;
  int iVar3;
  undefined1 local_10 [4];
  int local_c;
  int local_8;
  
  local_8 = param_1 << 1;
  puVar1 = FUN_004018f0(local_10,&local_8);
  local_c = FUN_00402a40(param_1 + 3,(char)*puVar1);
  iVar2 = FUN_00402a90(local_c,5,0x3c);
  iVar3 = FUN_00402a90(param_1 * 100,0x32,0xfa);
  return iVar3 + iVar2;
}

