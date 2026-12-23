
void FUN_1400537b0(longlong *param_1,longlong param_2,longlong *param_3,uint param_4)

{
  longlong lVar1;
  char cVar2;
  uint uVar3;
  undefined8 *puVar4;
  int iVar5;
  ulonglong uVar6;
  longlong lVar7;
  
  cVar2 = *(char *)(param_2 + 1);
  lVar7 = param_2;
  while( true ) {
    if (cVar2 != '\0') {
      FUN_14002fc30(*param_1,(int)cVar2,*(longlong **)(lVar7 + 0x10));
      *(undefined1 *)(lVar7 + 1) = 0;
      *(undefined8 *)(lVar7 + 0x10) = 0;
    }
    if (-1 < (int)param_4) break;
    if (*(char *)(*param_1 + 99) != '\0') {
      if (param_4 == 0xfffffff4) {
        return;
      }
      FUN_14002fc30(*param_1,param_4,param_3);
      return;
    }
    lVar1 = param_1[0x12];
    iVar5 = (int)((ulonglong)(lVar7 - lVar1) >> 3) * -0x55555555;
    if (iVar5 < 0) {
      iVar5 = (int)param_1[0x13] + -1;
    }
    lVar7 = lVar1 + (longlong)iVar5 * 0x18;
    cVar2 = *(char *)(lVar1 + 1 + (longlong)iVar5 * 0x18);
    if (cVar2 == '\0') {
      if (param_4 == 0xfffffffd) {
        *(int *)(lVar7 + 0x10) = (int)param_3;
        *(undefined1 *)(lVar7 + 1) = 0xfd;
      }
      else if (param_3 != (longlong *)0x0) {
        *(longlong **)(lVar7 + 0x10) = param_3;
        *(char *)(lVar7 + 1) = (char)param_4;
        if (param_4 == 0xfffffff4) {
          *(int *)(param_3 + 3) = (int)param_3[3] + 1;
        }
      }
      return;
    }
  }
  if (param_4 == 0) {
    if (param_3 != (longlong *)0x0) {
      uVar3 = FUN_1400d1d60((longlong)param_3);
      param_4 = uVar3 & 0x3fffffff;
      goto LAB_1400538b6;
    }
  }
  else if (param_3 != (longlong *)0x0) {
LAB_1400538b6:
    uVar6 = (ulonglong)param_4;
    puVar4 = FUN_14001cfd0(*param_1,uVar6 + 1);
    if (puVar4 != (undefined8 *)0x0) {
      FUN_1400d2d90(puVar4,param_3,uVar6);
      *(undefined1 *)((longlong)puVar4 + uVar6) = 0;
      goto LAB_1400538e2;
    }
  }
  puVar4 = (undefined8 *)0x0;
LAB_1400538e2:
  *(undefined8 **)(param_2 + 0x10) = puVar4;
  *(undefined1 *)(lVar7 + 1) = 0xf9;
  return;
}

