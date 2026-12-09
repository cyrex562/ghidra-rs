
undefined4 * __cdecl FUN_00401100(undefined4 *param_1,undefined4 param_2,double param_3)

{
  uint *puVar1;
  uint uVar2;
  int iVar3;
  longlong lVar4;
  
  memset(param_1,0,0x40);
  *param_1 = param_2;
  iVar3 = 0;
  do {
    *(double *)(param_1 + iVar3 * 2 + 2) = (double)iVar3 + param_3;
    lVar4 = FUN_00402730();
    puVar1 = param_1 + 0xe;
    uVar2 = *puVar1;
    *puVar1 = *puVar1 + (uint)lVar4;
    iVar3 = iVar3 + 1;
    param_1[0xf] = (int)((ulonglong)lVar4 >> 0x20) + param_1[0xf] + (uint)CARRY4(uVar2,(uint)lVar4);
  } while (iVar3 < 4);
  FUN_00401580(param_1 + 10,0x10,"big-%d",(char)param_2);
  return param_1;
}

