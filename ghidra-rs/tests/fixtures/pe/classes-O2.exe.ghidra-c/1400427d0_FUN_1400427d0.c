
void FUN_1400427d0(longlong *param_1,longlong *param_2,longlong param_3)

{
  bool bVar1;
  longlong lVar2;
  void *pvVar3;
  ulonglong _NewSize;
  longlong lVar4;
  bool bVar5;
  longlong lVar6;
  longlong lVar7;
  
  if (param_1[1] != 0) {
    bVar5 = true;
    lVar7 = 0;
    lVar4 = param_2[2];
    do {
      lVar6 = lVar4;
      if (!bVar5) {
        if ((ulonglong)param_2[3] < lVar4 + 2U) {
          _NewSize = param_2[3] * 2;
          if (_NewSize <= lVar4 + 0x3e2U) {
            _NewSize = lVar4 + 0x3e2U;
          }
          param_2[3] = _NewSize;
          pvVar3 = realloc((void *)param_2[1],_NewSize);
          param_2[1] = (longlong)pvVar3;
          if (pvVar3 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
            abort();
          }
          lVar6 = param_2[2];
        }
        else {
          pvVar3 = (void *)param_2[1];
        }
        *(undefined2 *)((longlong)pvVar3 + lVar6) = 0x202c;
        lVar6 = param_2[2] + 2;
        param_2[2] = lVar6;
      }
      param_3 = CONCAT71((int7)((ulonglong)param_3 >> 8),0x12);
      FUN_140041f10(*(longlong *)(*param_1 + lVar7 * 8),param_2,(uint)param_3,0);
      lVar2 = param_2[2];
      bVar1 = false;
      if (lVar6 == param_2[2]) {
        param_3 = lVar4;
        (**(code **)(*param_2 + 0x28))(param_2,lVar6,lVar4);
        param_2[2] = lVar4;
        lVar2 = lVar4;
        bVar1 = bVar5;
      }
      bVar5 = bVar1;
      lVar7 = lVar7 + 1;
      lVar4 = lVar2;
    } while (lVar7 != param_1[1]);
  }
  return;
}

