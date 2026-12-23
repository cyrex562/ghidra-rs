
void FUN_14000dde0(undefined8 *param_1,undefined8 *param_2,ulonglong param_3,undefined *param_4,
                  char param_5)

{
  byte bVar1;
  longlong *plVar2;
  longlong lVar3;
  bool bVar4;
  char cVar5;
  
  if (param_3 >> 0x1f == 0) {
    cVar5 = '\x02';
    if (param_5 != '\x04') {
      cVar5 = param_5;
    }
    FUN_14000d700(param_1,param_2,(int)param_3,cVar5,param_4);
    return;
  }
  if (param_4 + -1 < (undefined *)0xfffffffffffffffe) {
    (*(code *)param_4)(param_2);
  }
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

