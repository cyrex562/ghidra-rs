
void FUN_14008cc30(longlong *param_1,uint param_2,int param_3)

{
  int iVar1;
  longlong lVar2;
  byte bVar3;
  longlong *plVar4;
  longlong lVar5;
  int iVar6;
  
  plVar4 = (longlong *)param_1[2];
  if (plVar4 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar4 = FUN_1400119b0(param_1);
  }
  if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
    iVar6 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar6;
  }
  else {
    bVar3 = *(char *)((longlong)param_1 + 0x1f) - 1;
    *(byte *)((longlong)param_1 + 0x1f) = bVar3;
    iVar6 = *(int *)((longlong)param_1 + (ulonglong)bVar3 * 4 + 200);
  }
  if ((int)param_2 < 2) {
    FUN_1400117e0(param_1);
  }
  iVar1 = (int)plVar4[0x13];
  lVar5 = (longlong)iVar1;
  if (iVar1 < *(int *)((longlong)plVar4 + 0x9c)) {
    *(int *)(plVar4 + 0x13) = iVar1 + 1;
    lVar2 = plVar4[0x12];
    *(undefined4 *)(lVar2 + lVar5 * 0x18) = 0x8e;
    *(uint *)(lVar2 + 4 + lVar5 * 0x18) = param_2;
    *(int *)(lVar2 + 8 + lVar5 * 0x18) = iVar6;
    *(int *)(lVar2 + 0xc + lVar5 * 0x18) = param_3;
    *(undefined8 *)(lVar2 + 0x10 + lVar5 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar4,0x8e,param_2,iVar6,param_3);
  }
  plVar4 = (longlong *)param_1[0x14];
  if ((longlong *)param_1[0x14] == (longlong *)0x0) {
    plVar4 = param_1;
  }
  *(undefined1 *)((longlong)plVar4 + 0x21) = 1;
  FUN_140082750(param_1,"UPDATE %Q.sqlite_master SET rootpage=%d WHERE #%d AND rootpage=#%d",
                *(undefined8 *)(*(longlong *)(*param_1 + 0x20) + (longlong)param_3 * 0x20),
                (ulonglong)param_2);
  if (iVar6 != 0) {
    bVar3 = *(byte *)((longlong)param_1 + 0x1f);
    if ((ulonglong)bVar3 < 8) {
      *(byte *)((longlong)param_1 + 0x1f) = bVar3 + 1;
      *(int *)((longlong)param_1 + (ulonglong)bVar3 * 4 + 200) = iVar6;
    }
  }
  return;
}

