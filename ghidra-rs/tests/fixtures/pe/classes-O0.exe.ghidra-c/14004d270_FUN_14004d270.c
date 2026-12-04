
void FUN_14004d270(longlong param_1,longlong *param_2)

{
  undefined8 *puVar1;
  byte bVar2;
  char cVar3;
  void *pvVar4;
  longlong lVar5;
  ulonglong _NewSize;
  
  if (*(longlong *)(param_1 + 0x10) != 0) {
    (**(code **)(*param_2 + 0x10))(param_2);
    puVar1 = *(undefined8 **)(param_1 + 0x10);
    bVar2 = *(byte *)((longlong)puVar1 + 9) >> 6;
    if (bVar2 != 0) {
      if (bVar2 == 2) {
        cVar3 = (**(code **)*puVar1)(puVar1,param_2);
        if (cVar3 != '\0') goto LAB_14004d2fd;
      }
      lVar5 = param_2[2];
      if ((ulonglong)param_2[3] < lVar5 + 1U) {
        _NewSize = param_2[3] * 2;
        if (_NewSize <= lVar5 + 0x3e1U) {
          _NewSize = lVar5 + 0x3e1U;
        }
        param_2[3] = _NewSize;
        pvVar4 = realloc((void *)param_2[1],_NewSize);
        param_2[1] = (longlong)pvVar4;
        if (pvVar4 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
          abort();
        }
        lVar5 = param_2[2];
      }
      else {
        pvVar4 = (void *)param_2[1];
      }
      *(undefined1 *)((longlong)pvVar4 + lVar5) = 0x20;
      param_2[2] = param_2[2] + 1;
    }
  }
LAB_14004d2fd:
  lVar5 = *(longlong *)(param_1 + 0x18);
  (**(code **)(*param_2 + 0x10))(param_2,lVar5);
  if ((*(byte *)(lVar5 + 9) & 0xc0) == 0x40) {
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x00014004d333. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*param_2 + 0x18))(param_2,lVar5);
  return;
}

