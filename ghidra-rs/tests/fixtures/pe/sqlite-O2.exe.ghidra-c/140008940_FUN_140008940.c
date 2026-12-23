
undefined8 * FUN_140008940(longlong param_1,longlong param_2)

{
  byte bVar1;
  longlong *plVar2;
  undefined8 *puVar3;
  longlong lVar4;
  longlong lVar5;
  int iVar6;
  ulonglong uVar7;
  longlong *plVar8;
  
  if (param_2 == 0) {
    lVar4 = *(longlong *)(param_1 + 0x20);
LAB_140008a16:
    uVar7 = 0;
LAB_140008a20:
    plVar8 = *(longlong **)(lVar4 + 8 + uVar7 * 0x20);
    if (plVar8 != (longlong *)0x0) {
      plVar2 = (longlong *)plVar8[1];
      plVar2[1] = *plVar8;
      puVar3 = *(undefined8 **)(*plVar2 + 0x48);
      if ((undefined *)*puVar3 == &DAT_1400fe5a8) {
        if (*(longlong *)(puVar3[1] + 0x40) == 0) {
          return puVar3;
        }
        return (undefined8 *)0x0;
      }
    }
  }
  else if (0 < *(int *)(param_1 + 0x28)) {
    uVar7 = (ulonglong)(*(int *)(param_1 + 0x28) - 1);
    lVar4 = *(longlong *)(param_1 + 0x20);
    plVar8 = (longlong *)(uVar7 * 0x20 + lVar4);
    do {
      iVar6 = (int)uVar7;
      if (*plVar8 != 0) {
        lVar5 = 0;
        do {
          bVar1 = *(byte *)(*plVar8 + lVar5);
          if (bVar1 == *(byte *)(param_2 + lVar5)) {
            if ((ulonglong)bVar1 == 0) {
              if (iVar6 < 0) {
                return (undefined8 *)0x0;
              }
              goto LAB_140008a20;
            }
          }
          else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(param_2 + lVar5)]) break;
          lVar5 = lVar5 + 1;
        } while( true );
      }
      if (iVar6 == 0) {
        lVar5 = 0;
        do {
          bVar1 = (&DAT_1400ff83a)[lVar5];
          if (bVar1 == *(byte *)(param_2 + lVar5)) {
            if ((ulonglong)bVar1 == 0) goto LAB_140008a16;
          }
          else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(param_2 + lVar5)]) break;
          lVar5 = lVar5 + 1;
        } while( true );
      }
      plVar8 = plVar8 + -4;
      uVar7 = (ulonglong)(iVar6 - 1);
      if (iVar6 < 1) {
        return (undefined8 *)0x0;
      }
    } while( true );
  }
  return (undefined8 *)0x0;
}

