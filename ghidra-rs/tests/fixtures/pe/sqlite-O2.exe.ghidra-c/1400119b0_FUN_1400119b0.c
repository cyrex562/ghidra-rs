
longlong * FUN_1400119b0(longlong *param_1)

{
  longlong lVar1;
  longlong lVar2;
  longlong *plVar3;
  
  lVar1 = *param_1;
  if (*(ushort *)(lVar1 + 0x1a4) < 0x130) {
    if (*(int *)(lVar1 + 0x1a0) == 0) {
      *(int *)(lVar1 + 0x1b4) = *(int *)(lVar1 + 0x1b4) + 1;
LAB_140011a2a:
      plVar3 = (longlong *)FUN_14001d200(lVar1,0x130);
      if (plVar3 != (longlong *)0x0) goto LAB_140011a43;
    }
    else if (*(char *)(lVar1 + 99) == '\0') goto LAB_140011a2a;
    plVar3 = (longlong *)0x0;
  }
  else {
    plVar3 = *(longlong **)(lVar1 + 0x1c8);
    if (plVar3 == (longlong *)0x0) {
      plVar3 = *(longlong **)(lVar1 + 0x1c0);
      if (plVar3 == (longlong *)0x0) {
        *(int *)(lVar1 + 0x1b8) = *(int *)(lVar1 + 0x1b8) + 1;
        goto LAB_140011a2a;
      }
      *(longlong *)(lVar1 + 0x1c0) = *plVar3;
    }
    else {
      *(longlong *)(lVar1 + 0x1c8) = *plVar3;
    }
    *(int *)(lVar1 + 0x1b0) = *(int *)(lVar1 + 0x1b0) + 1;
LAB_140011a43:
    plVar3[0x24] = 0;
    plVar3[0x25] = 0;
    plVar3[0x22] = 0;
    plVar3[0x23] = 0;
    plVar3[0x20] = 0;
    plVar3[0x21] = 0;
    plVar3[0x1e] = 0;
    plVar3[0x1f] = 0;
    plVar3[0x1c] = 0;
    plVar3[0x1d] = 0;
    plVar3[0x1a] = 0;
    plVar3[0x1b] = 0;
    plVar3[0x18] = 0;
    plVar3[0x19] = 0;
    plVar3[0x16] = 0;
    plVar3[0x17] = 0;
    plVar3[0x14] = 0;
    plVar3[0x15] = 0;
    plVar3[0x12] = 0;
    plVar3[0x13] = 0;
    *plVar3 = lVar1;
    lVar2 = *(longlong *)(lVar1 + 8);
    if (lVar2 != 0) {
      *(longlong **)(lVar2 + 8) = plVar3;
    }
    plVar3[2] = lVar2;
    plVar3[1] = 0;
    *(longlong **)(lVar1 + 8) = plVar3;
    *(undefined4 *)((longlong)plVar3 + 0x24) = 0x16bceaa5;
    plVar3[3] = (longlong)param_1;
    param_1[2] = (longlong)plVar3;
    FUN_1400535b0((longlong)plVar3,0x3f,0,1,0);
  }
  return plVar3;
}

