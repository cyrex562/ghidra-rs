
void FUN_140098770(longlong param_1,int param_2,undefined4 param_3,int param_4)

{
  longlong *plVar1;
  longlong lVar2;
  longlong lVar3;
  undefined1 *puVar4;
  int iVar5;
  
  if ((*(int *)(param_1 + 0x30) == 0) && (param_2 - 1U < 2)) {
    plVar1 = *(longlong **)(param_1 + 0x10);
    if (*(char *)(*plVar1 + 99) == '\0') {
      lVar2 = plVar1[0x12];
      lVar3 = (longlong)param_4;
      FUN_14002fc30(*plVar1,(int)*(char *)(lVar2 + 1 + lVar3 * 0x18),
                    *(longlong **)(lVar2 + 0x10 + lVar3 * 0x18));
      *(undefined8 *)(lVar2 + 0x10 + lVar3 * 0x18) = 0;
      *(undefined2 *)(lVar2 + lVar3 * 0x18) = 0xb3;
    }
    iVar5 = param_4 + 1;
    if (param_4 < -1) {
      iVar5 = (int)plVar1[0x13] + -1;
    }
    if ((*(char *)(*plVar1 + 99) == '\0') &&
       (lVar2 = plVar1[0x12], *(char *)(lVar2 + (longlong)iVar5 * 0x18) == -0x4c)) {
      lVar3 = (longlong)(param_4 + 1);
      FUN_14002fc30(*plVar1,(int)*(char *)(lVar2 + 1 + lVar3 * 0x18),
                    *(longlong **)(lVar2 + 0x10 + lVar3 * 0x18));
      *(undefined8 *)(lVar2 + 0x10 + lVar3 * 0x18) = 0;
      *(undefined2 *)(lVar2 + lVar3 * 0x18) = 0xb3;
    }
    if (param_2 == 2) {
      if (param_4 < 0) {
        param_4 = (int)plVar1[0x13] + -1;
      }
      if (*(char *)(*plVar1 + 99) == '\0') {
        puVar4 = (undefined1 *)((longlong)param_4 * 0x18 + plVar1[0x12]);
      }
      else {
        puVar4 = &DAT_14011eb68;
      }
      *puVar4 = 0x49;
      *(undefined4 *)(puVar4 + 4) = 1;
      *(undefined4 *)(puVar4 + 8) = param_3;
    }
  }
  return;
}

