
undefined8 FUN_140003c20(uint param_1,longlong param_2,longlong param_3,longlong param_4)

{
  longlong *plVar1;
  longlong lVar2;
  ulonglong uVar3;
  undefined8 uVar4;
  ulonglong uVar5;
  
  plVar1 = (longlong *)(&DAT_140037100 + (ulonglong)((uint)param_2 & 0x1f8) * 8);
  do {
    LOCK();
    lVar2 = *plVar1;
    *plVar1 = 1;
    UNLOCK();
  } while (lVar2 != 0);
  uVar5 = (ulonglong)param_1;
  if (param_1 != 0) {
    uVar3 = 0;
    do {
      if (*(char *)(param_3 + uVar3) != *(char *)(param_2 + uVar3)) {
        uVar4 = 0;
        if (uVar5 != 0) {
          uVar3 = 0;
          do {
            *(undefined1 *)(param_3 + uVar3) = *(undefined1 *)(param_2 + uVar3);
            uVar3 = uVar3 + 1;
          } while (uVar3 < uVar5);
        }
        goto LAB_140003cb2;
      }
      uVar3 = uVar3 + 1;
    } while (uVar5 != uVar3);
  }
  uVar4 = 1;
  if (uVar5 != 0) {
    uVar3 = 0;
    do {
      *(undefined1 *)(param_2 + uVar3) = *(undefined1 *)(param_4 + uVar3);
      uVar3 = uVar3 + 1;
    } while (uVar3 < uVar5);
  }
LAB_140003cb2:
  *plVar1 = 0;
  return uVar4;
}

