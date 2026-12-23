
ulonglong FUN_140045ed0(byte *param_1,byte *param_2,longlong param_3,uint param_4,int *param_5)

{
  longlong lVar1;
  int iVar2;
  longlong *plVar3;
  ulonglong uVar4;
  
  if (param_2 == (byte *)0x0) {
    uVar4 = FUN_140040f20(param_1,param_3,param_4,param_5);
    return uVar4;
  }
  lVar1 = *(longlong *)(param_1 + 0x80);
  uVar4 = (ulonglong)*(ushort *)(lVar1 + 6) * 0x38 + 0x50;
  if (*(longlong *)(lVar1 + 0x10) == 0) {
    plVar3 = (longlong *)FUN_140002c10(uVar4);
  }
  else {
    plVar3 = FUN_14001cfd0(*(longlong *)(lVar1 + 0x10),uVar4);
  }
  if (plVar3 == (longlong *)0x0) {
    return 7;
  }
  plVar3[1] = (longlong)(plVar3 + 3);
  *plVar3 = lVar1;
  *(short *)(plVar3 + 2) = *(short *)(lVar1 + 6) + 1;
  FUN_1400417b0(lVar1,(uint)param_3,param_2,(longlong)plVar3);
  if ((*(ushort *)(plVar3 + 2) == 0) || (*(ushort *)(lVar1 + 8) < *(ushort *)(plVar3 + 2))) {
    uVar4 = 0xb;
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x10361)
    ;
  }
  else {
    uVar4 = FUN_140041280(param_1,plVar3,param_5);
    uVar4 = uVar4 & 0xffffffff;
  }
  lVar1 = *(longlong *)(*(longlong *)(param_1 + 0x80) + 0x10);
  if (lVar1 != 0) {
    if (*(longlong *)(lVar1 + 0x300) != 0) {
      FUN_14001cf80(lVar1,(ulonglong)plVar3);
      return uVar4;
    }
    if (plVar3 < *(longlong **)(lVar1 + 0x1f0)) {
      if (*(longlong **)(lVar1 + 0x1e0) <= plVar3) {
        *plVar3 = *(longlong *)(lVar1 + 0x1d8);
        *(longlong **)(lVar1 + 0x1d8) = plVar3;
        return uVar4;
      }
      if (*(longlong **)(lVar1 + 0x1e8) <= plVar3) {
        *plVar3 = *(longlong *)(lVar1 + 0x1c8);
        *(longlong **)(lVar1 + 0x1c8) = plVar3;
        return uVar4;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar2 = (*DAT_14011ca60)(plVar3);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(plVar3);
  return uVar4;
}

