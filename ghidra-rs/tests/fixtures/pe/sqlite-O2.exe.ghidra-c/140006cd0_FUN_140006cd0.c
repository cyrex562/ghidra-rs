
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_140006cd0(void)

{
  longlong *plVar1;
  undefined8 uVar2;
  longlong *plVar3;
  longlong *in_RDX;
  longlong *in_R8;
  longlong *plVar4;
  longlong in_R9;
  
  _DAT_14011e980 = 0;
  _DAT_14011e988 = 0;
  _DAT_14011e970 = 0;
  uRam000000014011e978 = 0;
  _DAT_14011e960 = 0;
  uRam000000014011e968 = 0;
  plVar3 = (longlong *)&DAT_14011e960;
  (*(code *)PTR_GetSystemInfo_14011c2a8)();
  uVar2 = FUN_1400020d0(plVar3,in_RDX,in_R8,in_R9);
  if ((int)uVar2 == 0) {
    if (DAT_14011e840 == &DAT_14011c780) {
      plVar3 = DAT_14011c790;
    }
    else if (DAT_14011e840 == (longlong *)0x0) {
      plVar3 = (longlong *)0x0;
    }
    else {
      in_R8 = DAT_14011e840;
      do {
        in_RDX = in_R8;
        in_R8 = (longlong *)in_RDX[2];
        if (in_R8 == (longlong *)0x0) break;
      } while (in_R8 != &DAT_14011c780);
      plVar3 = DAT_14011e840;
      if (in_R8 == &DAT_14011c780) {
        in_RDX[2] = (longlong)DAT_14011c790;
        in_R8 = DAT_14011c790;
      }
    }
    DAT_14011e840 = &DAT_14011c780;
    DAT_14011c790 = plVar3;
  }
  uVar2 = FUN_1400020d0(plVar3,in_RDX,in_R8,in_R9);
  plVar1 = DAT_14011e840;
  if ((int)uVar2 == 0) {
    if (DAT_14011e840 == (longlong *)&DAT_14011c828) {
      DAT_14011e840 = DAT_14011c838;
      plVar3 = DAT_14011c838;
      if (DAT_14011c838 == (longlong *)0x0) goto LAB_140006dd7;
    }
    else {
      plVar3 = DAT_14011e840;
      if (DAT_14011e840 == (longlong *)0x0) {
LAB_140006dd7:
        DAT_14011c838 = (longlong *)0x0;
        DAT_14011e840 = (longlong *)&DAT_14011c828;
        goto LAB_140006de9;
      }
      in_R8 = DAT_14011e840;
      do {
        plVar4 = in_R8;
        in_R8 = (longlong *)plVar4[2];
        if (in_R8 == (longlong *)0x0) break;
      } while (in_R8 != (longlong *)&DAT_14011c828);
      plVar3 = plVar1;
      if (in_R8 == (longlong *)&DAT_14011c828) {
        plVar4[2] = (longlong)DAT_14011c838;
        in_R8 = DAT_14011c838;
      }
    }
    in_RDX = (longlong *)plVar3[2];
    DAT_14011c838 = in_RDX;
    plVar3[2] = (longlong)&DAT_14011c828;
  }
LAB_140006de9:
  uVar2 = FUN_1400020d0(plVar3,in_RDX,in_R8,in_R9);
  plVar1 = DAT_14011e840;
  if ((int)uVar2 == 0) {
    if (DAT_14011e840 == (longlong *)&DAT_14011c8d0) {
      DAT_14011e840 = DAT_14011c8e0;
      plVar3 = DAT_14011c8e0;
      if (DAT_14011c8e0 == (longlong *)0x0) goto LAB_140006e57;
    }
    else {
      plVar3 = DAT_14011e840;
      if (DAT_14011e840 == (longlong *)0x0) {
LAB_140006e57:
        DAT_14011c8e0 = (longlong *)0x0;
        DAT_14011e840 = (longlong *)&DAT_14011c8d0;
        goto LAB_140006e69;
      }
      in_R8 = DAT_14011e840;
      do {
        plVar4 = in_R8;
        in_R8 = (longlong *)plVar4[2];
        if (in_R8 == (longlong *)0x0) break;
      } while (in_R8 != (longlong *)&DAT_14011c8d0);
      plVar3 = plVar1;
      if (in_R8 == (longlong *)&DAT_14011c8d0) {
        plVar4[2] = (longlong)DAT_14011c8e0;
        in_R8 = DAT_14011c8e0;
      }
    }
    in_RDX = (longlong *)plVar3[2];
    DAT_14011c8e0 = in_RDX;
    plVar3[2] = (longlong)&DAT_14011c8d0;
  }
LAB_140006e69:
  uVar2 = FUN_1400020d0(plVar3,in_RDX,in_R8,in_R9);
  plVar3 = DAT_14011e840;
  if ((int)uVar2 != 0) {
    return 0;
  }
  if (DAT_14011e840 == (longlong *)&DAT_14011c978) {
    DAT_14011e840 = DAT_14011c988;
    plVar3 = DAT_14011c988;
    if (DAT_14011c988 == (longlong *)0x0) goto LAB_140006ee9;
  }
  else {
    if (DAT_14011e840 == (longlong *)0x0) {
LAB_140006ee9:
      DAT_14011c988 = (longlong *)0x0;
      DAT_14011e840 = (longlong *)&DAT_14011c978;
      return 0;
    }
    plVar1 = DAT_14011e840;
    do {
      plVar4 = plVar1;
      plVar1 = (longlong *)plVar4[2];
      if (plVar1 == (longlong *)0x0) break;
    } while (plVar1 != (longlong *)&DAT_14011c978);
    if (plVar1 == (longlong *)&DAT_14011c978) {
      plVar4[2] = (longlong)DAT_14011c988;
    }
  }
  DAT_14011c988 = (longlong *)plVar3[2];
  plVar3[2] = (longlong)&DAT_14011c978;
  return 0;
}

