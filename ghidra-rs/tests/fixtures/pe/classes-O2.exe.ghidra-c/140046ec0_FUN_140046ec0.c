
void FUN_140046ec0(longlong param_1,longlong *param_2)

{
  undefined4 uVar1;
  uint uVar2;
  longlong lVar3;
  longlong lVar4;
  void *pvVar5;
  ulonglong uVar6;
  longlong lVar7;
  uint uVar8;
  
  lVar4 = param_2[4];
  uVar1 = *(undefined4 *)((longlong)param_2 + 0x24);
  param_2[4] = -1;
  lVar7 = param_2[2];
  lVar3 = *(longlong *)(param_1 + 0x10);
  (**(code **)(*param_2 + 0x10))(param_2,lVar3);
  if ((*(byte *)(lVar3 + 9) & 0xc0) != 0x40) {
    (**(code **)(*param_2 + 0x18))(param_2,lVar3);
  }
  uVar2 = *(uint *)((longlong)param_2 + 0x24);
  if (uVar2 == 0xffffffff) {
    lVar7 = param_2[2];
    if ((ulonglong)param_2[3] < lVar7 + 3U) {
      uVar6 = param_2[3] * 2;
      if (uVar6 <= lVar7 + 0x3e3U) {
        uVar6 = lVar7 + 0x3e3U;
      }
      param_2[3] = uVar6;
      pvVar5 = realloc((void *)param_2[1],uVar6);
      param_2[1] = (longlong)pvVar5;
      if (pvVar5 == (void *)0x0) {
LAB_140047062:
                    /* WARNING: Subroutine does not return */
        abort();
      }
      lVar7 = param_2[2];
    }
    else {
      pvVar5 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar5 + lVar7 + 2) = 0x2e;
    *(undefined2 *)((longlong)pvVar5 + lVar7) = 0x2e2e;
    lVar7 = param_2[2] + 3;
  }
  else {
    if (uVar2 != 0) {
      if (1 < uVar2) {
        uVar8 = 1;
        do {
          lVar7 = param_2[2];
          if ((ulonglong)param_2[3] < lVar7 + 2U) {
            uVar6 = param_2[3] * 2;
            if (uVar6 <= lVar7 + 0x3e2U) {
              uVar6 = lVar7 + 0x3e2U;
            }
            param_2[3] = uVar6;
            pvVar5 = realloc((void *)param_2[1],uVar6);
            param_2[1] = (longlong)pvVar5;
            if (pvVar5 == (void *)0x0) goto LAB_140047062;
            lVar7 = param_2[2];
          }
          else {
            pvVar5 = (void *)param_2[1];
          }
          *(undefined2 *)((longlong)pvVar5 + lVar7) = 0x202c;
          param_2[2] = param_2[2] + 2;
          *(uint *)(param_2 + 4) = uVar8;
          lVar7 = *(longlong *)(param_1 + 0x10);
          (**(code **)(*param_2 + 0x10))(param_2,lVar7);
          if ((*(byte *)(lVar7 + 9) & 0xc0) != 0x40) {
            (**(code **)(*param_2 + 0x18))(param_2,lVar7);
          }
          uVar8 = uVar8 + 1;
        } while (uVar2 != uVar8);
      }
      goto LAB_140047049;
    }
    (**(code **)(*param_2 + 0x28))(param_2,param_2[2],lVar7);
  }
  param_2[2] = lVar7;
LAB_140047049:
  *(undefined4 *)((longlong)param_2 + 0x24) = uVar1;
  *(int *)(param_2 + 4) = (int)lVar4;
  return;
}

