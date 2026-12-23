
void FUN_140080d60(longlong *param_1,uint param_2)

{
  longlong lVar1;
  int iVar2;
  longlong *plVar3;
  longlong lVar4;
  
  plVar3 = (longlong *)param_1[2];
  if (plVar3 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar3 = FUN_1400119b0(param_1);
  }
  if ((param_2 != 1) &&
     (*(char *)(*(longlong *)(*(longlong *)(*param_1 + 0x20) + 8 + (ulonglong)param_2 * 0x20) + 0x11
               ) != '\0')) {
    FUN_1400745f0(param_1,param_2,1,'\x01',"sqlite_master");
  }
  iVar2 = (int)plVar3[0x13];
  if (iVar2 < *(int *)((longlong)plVar3 + 0x9c)) {
    lVar4 = (longlong)iVar2;
    *(int *)(plVar3 + 0x13) = iVar2 + 1;
    lVar1 = plVar3[0x12];
    *(undefined8 *)(lVar1 + lVar4 * 0x18) = 0x65;
    *(undefined4 *)(lVar1 + 8 + lVar4 * 0x18) = 1;
    *(uint *)(lVar1 + 0xc + lVar4 * 0x18) = param_2;
    *(undefined8 *)(lVar1 + 0x10 + lVar4 * 0x18) = 0;
  }
  else {
    iVar2 = FUN_1400535b0((longlong)plVar3,0x65,0,1,param_2);
  }
  if (*(char *)(*plVar3 + 99) == '\0') {
    lVar1 = plVar3[0x12];
    *(undefined1 *)(lVar1 + 1 + (longlong)iVar2 * 0x18) = 0xfd;
    *(undefined4 *)(lVar1 + 0x10 + (longlong)iVar2 * 0x18) = 5;
    iVar2 = *(int *)((longlong)param_1 + 0x34);
  }
  else {
    iVar2 = *(int *)((longlong)param_1 + 0x34);
  }
  if (iVar2 == 0) {
    *(undefined4 *)((longlong)param_1 + 0x34) = 1;
  }
  return;
}

