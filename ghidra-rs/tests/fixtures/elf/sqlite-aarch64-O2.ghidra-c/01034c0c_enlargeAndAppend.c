
void enlargeAndAppend(long param_1,____const_u8 param_2,undefined4 param_3)

{
  uint uVar1;
  
  uVar1 = sqlite3StrAccumEnlarge(param_1,param_3);
  if (0 < (int)uVar1) {
    memcpyFast((____u8)(*(long *)(param_1 + 8) + (ulong)*(uint *)(param_1 + 0x18)),param_2,
               (ulong)uVar1);
    *(uint *)(param_1 + 0x18) = *(int *)(param_1 + 0x18) + uVar1;
  }
  return;
}

