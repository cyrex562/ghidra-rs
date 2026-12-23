
void FUN_1400c5260(undefined8 *param_1)

{
  ushort uVar1;
  longlong *plVar2;
  longlong lVar3;
  ushort uVar4;
  longlong *plVar5;
  ushort uVar6;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    plVar5 = (longlong *)FUN_14000e330((longlong)param_1,0);
  }
  else {
    plVar5 = *(longlong **)(param_1[2] + 0x10);
  }
  if (plVar5 != (longlong *)0x0) {
    if ((short)plVar5[1] != 0) {
      plVar2 = (longlong *)*param_1;
      if ((*(byte *)((longlong)plVar2 + 9) & 0x24) != 0) {
        FUN_140032c20(plVar2);
      }
      lVar3 = plVar5[1];
      *plVar2 = *plVar5;
      plVar2[1] = lVar3;
      plVar2[2] = plVar5[2];
      uVar1 = *(ushort *)(plVar2 + 1);
      uVar4 = uVar1 & 0xfbff;
      *(ushort *)(plVar2 + 1) = uVar4;
      uVar6 = *(ushort *)(plVar5 + 1);
      if (((uVar1 & 0x12) != 0) && ((uVar6 & 0x800) == 0)) {
        *(ushort *)(plVar2 + 1) = uVar4 | 0x1000;
        FUN_14000d550(plVar2);
        uVar6 = *(ushort *)(plVar5 + 1);
      }
      if ((uVar6 & 0x2400) != 0) goto LAB_1400c5304;
    }
    if ((int)plVar5[4] != 0) {
LAB_1400c5304:
      FUN_140032b50(plVar5);
      return;
    }
  }
  return;
}

