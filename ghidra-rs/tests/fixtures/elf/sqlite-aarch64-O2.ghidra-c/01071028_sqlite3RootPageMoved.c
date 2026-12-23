
void sqlite3RootPageMoved(long param_1,int param_2,int param_3,undefined4 param_4)

{
  long lVar1;
  long *plVar2;
  
  lVar1 = *(long *)(*(long *)(param_1 + 0x20) + (long)param_2 * 0x20 + 0x18);
  for (plVar2 = *(long **)(lVar1 + 0x10); plVar2 != (long *)0x0; plVar2 = (long *)*plVar2) {
    if (*(int *)(plVar2[2] + 0x28) == param_3) {
      *(undefined4 *)(plVar2[2] + 0x28) = param_4;
    }
  }
  for (plVar2 = *(long **)(lVar1 + 0x28); plVar2 != (long *)0x0; plVar2 = (long *)*plVar2) {
    if (*(int *)(plVar2[2] + 0x58) == param_3) {
      *(undefined4 *)(plVar2[2] + 0x58) = param_4;
    }
  }
  return;
}

