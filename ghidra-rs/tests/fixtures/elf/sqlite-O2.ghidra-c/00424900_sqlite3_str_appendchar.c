
void sqlite3_str_appendchar(long param_1,int param_2,undefined1 param_3)

{
  uint uVar1;
  ulong uVar2;
  
  uVar1 = *(uint *)(param_1 + 0x18);
  uVar2 = (ulong)uVar1;
  if ((long)((long)param_2 + uVar2) < (long)(ulong)*(uint *)(param_1 + 0x10)) {
    if (param_2 < 1) {
      return;
    }
  }
  else {
    param_2 = sqlite3StrAccumEnlarge();
    if (param_2 < 1) {
      return;
    }
    uVar1 = *(uint *)(param_1 + 0x18);
    uVar2 = (ulong)uVar1;
  }
  *(uint *)(param_1 + 0x18) = uVar1 + 1;
  *(undefined1 *)(*(long *)(param_1 + 8) + uVar2) = param_3;
  while (param_2 = param_2 + -1, param_2 != 0) {
    uVar1 = *(uint *)(param_1 + 0x18);
    *(uint *)(param_1 + 0x18) = uVar1 + 1;
    *(undefined1 *)(*(long *)(param_1 + 8) + (ulong)uVar1) = param_3;
  }
  return;
}

