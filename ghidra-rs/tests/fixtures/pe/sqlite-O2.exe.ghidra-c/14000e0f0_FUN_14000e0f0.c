
void FUN_14000e0f0(undefined8 *param_1)

{
  byte bVar1;
  longlong *plVar2;
  longlong lVar3;
  bool bVar4;
  
  *(undefined4 *)((longlong)param_1 + 0x24) = 0x12;
  plVar2 = (longlong *)*param_1;
  if (plVar2[5] == 0) {
    bVar4 = false;
    bVar1 = *(byte *)((longlong)plVar2 + 9);
  }
  else {
    bVar4 = *(int *)(plVar2[5] + 0x88) < 0x16;
    bVar1 = *(byte *)((longlong)plVar2 + 9);
  }
  if (((bVar1 & 0x24) != 0) || ((int)plVar2[4] != 0)) {
    FUN_140032b50(plVar2);
  }
  plVar2[2] = (longlong)"string or blob too big";
  plVar2[6] = 0;
  *(undefined4 *)((longlong)plVar2 + 0xc) = 0x16;
  *(undefined2 *)(plVar2 + 1) = 0xa02;
  *(undefined1 *)((longlong)plVar2 + 10) = 1;
  if (((bVar4) && (plVar2[5] != 0)) && (lVar3 = *(longlong *)(plVar2[5] + 0x160), lVar3 != 0)) {
    *(undefined4 *)(lVar3 + 0x18) = 0x12;
    *(int *)(lVar3 + 0x30) = *(int *)(lVar3 + 0x30) + 1;
  }
  return;
}

