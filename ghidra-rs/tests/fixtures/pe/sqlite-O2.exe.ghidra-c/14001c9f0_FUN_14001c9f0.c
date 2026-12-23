
undefined * FUN_14001c9f0(longlong param_1,longlong param_2)

{
  byte bVar1;
  longlong lVar2;
  longlong lVar3;
  int iVar4;
  ulonglong uVar5;
  longlong *plVar6;
  
  if (param_2 == 0) {
    lVar2 = *(longlong *)(param_1 + 0x20);
LAB_14001cac6:
    uVar5 = 0;
LAB_14001cad0:
    lVar2 = *(longlong *)(lVar2 + 8 + uVar5 * 0x20);
    if (lVar2 != 0) {
      lVar2 = **(longlong **)(lVar2 + 8);
      if (*(char *)(lVar2 + 0x13) == '\0') {
        return *(undefined **)(lVar2 + 0xd0);
      }
      return &DAT_1400fe6b6;
    }
  }
  else if (0 < *(int *)(param_1 + 0x28)) {
    uVar5 = (ulonglong)(*(int *)(param_1 + 0x28) - 1);
    lVar2 = *(longlong *)(param_1 + 0x20);
    plVar6 = (longlong *)(uVar5 * 0x20 + lVar2);
    do {
      iVar4 = (int)uVar5;
      if (*plVar6 != 0) {
        lVar3 = 0;
        do {
          bVar1 = *(byte *)(*plVar6 + lVar3);
          if (bVar1 == *(byte *)(param_2 + lVar3)) {
            if ((ulonglong)bVar1 == 0) {
              if (iVar4 < 0) {
                return (undefined *)0x0;
              }
              goto LAB_14001cad0;
            }
          }
          else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(param_2 + lVar3)]) break;
          lVar3 = lVar3 + 1;
        } while( true );
      }
      if (iVar4 == 0) {
        lVar3 = 0;
        do {
          bVar1 = (&DAT_1400ff83a)[lVar3];
          if (bVar1 == *(byte *)(param_2 + lVar3)) {
            if ((ulonglong)bVar1 == 0) goto LAB_14001cac6;
          }
          else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(param_2 + lVar3)]) break;
          lVar3 = lVar3 + 1;
        } while( true );
      }
      plVar6 = plVar6 + -4;
      uVar5 = (ulonglong)(iVar4 - 1);
      if (iVar4 < 1) {
        return (undefined *)0x0;
      }
    } while( true );
  }
  return (undefined *)0x0;
}

