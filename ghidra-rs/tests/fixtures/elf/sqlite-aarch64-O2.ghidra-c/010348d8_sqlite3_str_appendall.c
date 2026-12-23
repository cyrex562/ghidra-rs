
void sqlite3_str_appendall(long param_1,c_char *param_2)

{
  uint uVar1;
  uint uVar2;
  usize uVar3;
  uint uVar4;
  
  if (param_2 == (c_char *)0x0) {
    if (*(uint *)(param_1 + 0x10) <= *(uint *)(param_1 + 0x18)) {
      uVar4 = 0;
      goto LAB_01034960;
    }
  }
  else {
    uVar3 = strlen(param_2);
    uVar2 = *(uint *)(param_1 + 0x18);
    uVar4 = (uint)uVar3 & 0x3fffffff;
    uVar1 = uVar4 + uVar2;
    if (*(uint *)(param_1 + 0x10) <= uVar1) {
LAB_01034960:
      enlargeAndAppend(param_1,param_2,uVar4);
      return;
    }
    if ((uVar3 & 0x3fffffff) != 0) {
      *(uint *)(param_1 + 0x18) = uVar1;
      memcpyFast((____u8)(*(long *)(param_1 + 8) + (ulong)uVar2),param_2,uVar3 & 0x3fffffff);
      return;
    }
  }
  return;
}

