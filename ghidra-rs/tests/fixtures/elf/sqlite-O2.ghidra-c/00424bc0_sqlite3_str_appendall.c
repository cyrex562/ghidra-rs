
void sqlite3_str_appendall(long param_1,char *param_2)

{
  uint uVar1;
  uint uVar2;
  size_t sVar3;
  uint uVar4;
  ulong __n;
  
  uVar1 = *(uint *)(param_1 + 0x18);
  uVar2 = *(uint *)(param_1 + 0x10);
  if (param_2 == (char *)0x0) {
    if (uVar2 <= uVar1) {
      __n = 0;
      goto LAB_00424c37;
    }
  }
  else {
    sVar3 = strlen(param_2);
    uVar4 = (uint)sVar3 & 0x3fffffff;
    __n = (ulong)uVar4;
    uVar4 = uVar4 + uVar1;
    if (uVar2 <= uVar4) {
LAB_00424c37:
      enlargeAndAppend(param_1,param_2,__n);
      return;
    }
    if ((sVar3 & 0x3fffffff) != 0) {
      *(uint *)(param_1 + 0x18) = uVar4;
      memcpy((void *)((ulong)uVar1 + *(long *)(param_1 + 8)),param_2,__n);
      return;
    }
  }
  return;
}

