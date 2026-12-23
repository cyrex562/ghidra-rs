
byte FUN_140062c50(longlong *param_1,longlong *param_2,longlong *param_3,longlong *param_4)

{
  uint uVar1;
  longlong lVar2;
  byte bVar3;
  longlong lVar4;
  char cVar5;
  uint uVar6;
  ulonglong uVar7;
  char cVar8;
  longlong lVar9;
  
  if (param_2 == (longlong *)0x0) {
    bVar3 = 0;
    goto LAB_140062eb0;
  }
  uVar1 = *(uint *)(param_2 + 1);
  lVar9 = 0;
  do {
    lVar2 = lVar9 * 3;
    if ((uVar1 == (byte)(&DAT_140105fd1)[lVar2]) && (*param_2 != 0)) {
      if (uVar1 != 0) {
        lVar4 = 0;
        uVar6 = uVar1 + 1;
        while (uVar7 = (ulonglong)*(byte *)(*param_2 + lVar4), uVar7 != 0) {
          cVar5 = (&DAT_1400fd2b0)[uVar7];
          cVar8 = (&DAT_1400fd2b0)
                  [(byte)"naturaleftouterightfullinnercross"
                         [(ulonglong)(byte)(&DAT_140105fd0)[lVar2] + lVar4]];
          if (cVar5 != cVar8) goto LAB_140062cb0;
          uVar6 = uVar6 - 1;
          lVar4 = lVar4 + 1;
          if (uVar6 < 2) goto LAB_140062d20;
        }
        cVar8 = (&DAT_1400fd2b0)
                [(byte)"naturaleftouterightfullinnercross"
                       [(ulonglong)(byte)(&DAT_140105fd0)[lVar2] + lVar4]];
        cVar5 = '\0';
LAB_140062cb0:
        if (cVar5 != cVar8) goto LAB_140062cb9;
      }
LAB_140062d20:
      bVar3 = (&DAT_140105fd2)[lVar2];
      if (param_3 == (longlong *)0x0) goto LAB_140062eb0;
      uVar1 = *(uint *)(param_3 + 1);
      lVar9 = 0;
      goto LAB_140062d6f;
    }
LAB_140062cb9:
    lVar9 = lVar9 + 1;
  } while (lVar9 != 7);
  bVar3 = 0;
  goto LAB_140062e00;
LAB_140062d6f:
  do {
    lVar2 = lVar9 * 3;
    if ((uVar1 == (byte)(&DAT_140105fd1)[lVar2]) && (*param_3 != 0)) {
      if (uVar1 != 0) {
        lVar4 = 0;
        uVar6 = uVar1 + 1;
        while (uVar7 = (ulonglong)*(byte *)(*param_3 + lVar4), uVar7 != 0) {
          cVar5 = (&DAT_1400fd2b0)[uVar7];
          cVar8 = (&DAT_1400fd2b0)
                  [(byte)"naturaleftouterightfullinnercross"
                         [lVar4 + (ulonglong)(byte)(&DAT_140105fd0)[lVar2]]];
          if (cVar5 != cVar8) goto LAB_140062d58;
          uVar6 = uVar6 - 1;
          lVar4 = lVar4 + 1;
          if (uVar6 < 2) goto LAB_140062dce;
        }
        cVar8 = (&DAT_1400fd2b0)
                [(byte)"naturaleftouterightfullinnercross"
                       [(ulonglong)(byte)(&DAT_140105fd0)[lVar2] + lVar4]];
        cVar5 = '\0';
LAB_140062d58:
        if (cVar5 != cVar8) goto LAB_140062d61;
      }
LAB_140062dce:
      bVar3 = bVar3 | (&DAT_140105fd2)[lVar2];
      if (param_4 == (longlong *)0x0) goto LAB_140062eb0;
      uVar1 = *(uint *)(param_4 + 1);
      lVar9 = 0;
      goto LAB_140062e29;
    }
LAB_140062d61:
    lVar9 = lVar9 + 1;
  } while (lVar9 != 7);
  goto LAB_140062e00;
LAB_140062e29:
  do {
    lVar2 = lVar9 * 3;
    if ((uVar1 == (byte)(&DAT_140105fd1)[lVar2]) && (*param_4 != 0)) {
      if (uVar1 != 0) {
        lVar4 = 0;
        uVar6 = uVar1 + 1;
        while (uVar7 = (ulonglong)*(byte *)(*param_4 + lVar4), uVar7 != 0) {
          cVar5 = (&DAT_1400fd2b0)[uVar7];
          cVar8 = (&DAT_1400fd2b0)
                  [(byte)"naturaleftouterightfullinnercross"
                         [lVar4 + (ulonglong)(byte)(&DAT_140105fd0)[lVar2]]];
          if (cVar5 != cVar8) goto LAB_140062e17;
          uVar6 = uVar6 - 1;
          lVar4 = lVar4 + 1;
          if (uVar6 < 2) goto LAB_140062e90;
        }
        cVar8 = (&DAT_1400fd2b0)
                [(byte)"naturaleftouterightfullinnercross"
                       [(ulonglong)(byte)(&DAT_140105fd0)[lVar2] + lVar4]];
        cVar5 = '\0';
LAB_140062e17:
        if (cVar5 != cVar8) goto LAB_140062e1f;
      }
LAB_140062e90:
      bVar3 = (&DAT_140105fd2)[lVar2] | bVar3;
      goto LAB_140062eb0;
    }
LAB_140062e1f:
    lVar9 = lVar9 + 1;
  } while (lVar9 != 7);
LAB_140062e00:
  bVar3 = bVar3 | 0x40;
LAB_140062eb0:
  if ((~bVar3 & 0x21) == 0 || (bVar3 & 0x40) != 0) {
    FUN_1400117e0(param_1);
  }
  else {
    if ((bVar3 & 0x20) == 0) {
      return bVar3;
    }
    if ((bVar3 & 0x18) == 8) {
      return bVar3;
    }
    FUN_1400117e0(param_1);
  }
  return 1;
}

