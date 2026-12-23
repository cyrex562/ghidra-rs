
void FUN_140090d70(longlong param_1)

{
  longlong *plVar1;
  undefined4 uVar2;
  int iVar3;
  undefined1 *puVar4;
  
  iVar3 = *(int *)(param_1 + 0x118);
  if (iVar3 == 0) {
    uVar2 = 0;
  }
  else {
    plVar1 = *(longlong **)(param_1 + 0x10);
    if (iVar3 < 0) {
      iVar3 = (int)plVar1[0x13] + -1;
    }
    if (*(char *)(*plVar1 + 99) == '\0') {
      puVar4 = (undefined1 *)((longlong)iVar3 * 0x18 + plVar1[0x12]);
    }
    else {
      puVar4 = &DAT_14011eb68;
    }
    uVar2 = *(undefined4 *)(puVar4 + 8);
  }
  *(undefined4 *)(param_1 + 0x118) = uVar2;
  return;
}

