
void sqlite3_str_append(long param_1,____const_u8 param_2,int param_3)

{
  uint uVar1;
  uint uVar2;
  
  uVar2 = *(uint *)(param_1 + 0x18);
  uVar1 = uVar2 + param_3;
  if (*(uint *)(param_1 + 0x10) <= uVar1) {
    enlargeAndAppend();
    return;
  }
  if (param_3 == 0) {
    return;
  }
  *(uint *)(param_1 + 0x18) = uVar1;
  memcpyFast((____u8)(*(long *)(param_1 + 8) + (ulong)uVar2),param_2,(long)param_3);
  return;
}

