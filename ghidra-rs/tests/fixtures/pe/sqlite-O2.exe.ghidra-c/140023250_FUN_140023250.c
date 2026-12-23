
int FUN_140023250(longlong param_1,longlong *param_2,longlong *param_3,longlong *param_4)

{
  uint uVar1;
  bool bVar2;
  int iVar3;
  uint uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  longlong *plVar7;
  longlong lVar8;
  longlong local_48;
  longlong local_40;
  uint local_38;
  
  if (*(int *)(param_1 + 0x30) != 0) {
    return *(int *)(param_1 + 0x30);
  }
  plVar7 = param_2;
  if (*(longlong *)(param_1 + 0x120) == 0) {
    while( true ) {
      if ((3 < *(byte *)(param_1 + 0x16)) && (*(byte *)(param_1 + 0x16) != 5)) goto LAB_1400232c5;
      if (*(char *)(param_1 + 0x11) != '\0') break;
      plVar7 = (longlong *)0x4;
      iVar3 = (**(code **)(**(longlong **)(param_1 + 0x48) + 0x38))();
      if (iVar3 != 5) {
        if (iVar3 != 0) {
          return iVar3;
        }
        break;
      }
      iVar3 = (**(code **)(param_1 + 0xe0))(*(undefined8 *)(param_1 + 0xe8));
      if (iVar3 == 0) {
        return 5;
      }
    }
    *(undefined1 *)(param_1 + 0x16) = 4;
  }
LAB_1400232c5:
  if (*(char *)(param_1 + 0xb) != '\0') goto LAB_1400232e3;
  if ((**(longlong **)(param_1 + 0x50) == 0) || (*(char *)(param_1 + 9) == '\x04')) {
    *(undefined8 *)(param_1 + 0x68) = *(undefined8 *)(param_1 + 0x60);
    goto LAB_1400232e3;
  }
  if (**(longlong **)(param_1 + 0x48) == 0) {
    uVar4 = 0;
LAB_140023351:
    local_40 = -0x289c5edf06fa2a27;
    uVar1 = *(uint *)(param_1 + 0x34);
    local_38 = uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 << 0x18;
    if (*(longlong *)(param_1 + 0x60) == 0) {
      lVar8 = 0;
    }
    else {
      uVar5 = *(longlong *)(param_1 + 0x60) - 1;
      uVar6 = (ulonglong)*(uint *)(param_1 + 0xb8);
      if (uVar5 >> 0x20 == 0) {
        uVar5 = (uVar5 & 0xffffffff) / uVar6;
      }
      else {
        uVar5 = (longlong)uVar5 / (longlong)uVar6;
      }
      lVar8 = (uVar5 + 1) * uVar6;
    }
    iVar3 = (**(code **)(**(longlong **)(param_1 + 0x50) + 0x10))
                      (*(longlong **)(param_1 + 0x50),&local_48,8,lVar8);
    if (iVar3 == 0) {
      if (local_48 == -0x289c5edf06fa2a27) {
        iVar3 = (**(code **)(**(longlong **)(param_1 + 0x50) + 0x18))
                          (*(longlong **)(param_1 + 0x50),&DAT_1400fe7c3,1,lVar8);
        goto joined_r0x00014002349f;
      }
    }
    else {
joined_r0x00014002349f:
      if ((iVar3 != 0x20a) && (iVar3 != 0)) {
        return iVar3;
      }
    }
    if (((((uVar4 & 0x400) == 0) && (*(char *)(param_1 + 0xc) != '\0')) &&
        (*(char *)(param_1 + 0xe) != '\0')) &&
       (iVar3 = (**(code **)(**(longlong **)(param_1 + 0x50) + 0x28))(), iVar3 != 0)) {
      return iVar3;
    }
    param_4 = *(longlong **)(param_1 + 0x68);
    plVar7 = &local_40;
    param_3 = (longlong *)0xc;
    iVar3 = (**(code **)(**(longlong **)(param_1 + 0x50) + 0x18))();
    if (iVar3 != 0) {
      return iVar3;
    }
    bVar2 = false;
  }
  else {
    uVar4 = (**(code **)(**(longlong **)(param_1 + 0x48) + 0x60))();
    bVar2 = true;
    if ((uVar4 & 0x200) == 0) goto LAB_140023351;
  }
  if ((((uVar4 & 0x400) == 0) &&
      (uVar4 = (uint)(*(byte *)(param_1 + 0xe) == 3) << 4 | (uint)*(byte *)(param_1 + 0xe),
      plVar7 = (longlong *)(ulonglong)uVar4, uVar4 != 0)) &&
     (iVar3 = (**(code **)(**(longlong **)(param_1 + 0x50) + 0x28))(), iVar3 != 0)) {
    return iVar3;
  }
  *(undefined8 *)(param_1 + 0x68) = *(undefined8 *)(param_1 + 0x60);
  if ((int)param_2 != 0 && !bVar2) {
    *(undefined4 *)(param_1 + 0x34) = 0;
    iVar3 = FUN_140025cb0(param_1,plVar7,param_3,param_4);
    if (iVar3 != 0) {
      return iVar3;
    }
  }
LAB_1400232e3:
  plVar7 = *(longlong **)(param_1 + 0x118);
  for (lVar8 = *plVar7; lVar8 != 0; lVar8 = *(longlong *)(lVar8 + 0x38)) {
    *(byte *)(lVar8 + 0x34) = *(byte *)(lVar8 + 0x34) & 0xf7;
  }
  plVar7[2] = plVar7[1];
  *(undefined1 *)(param_1 + 0x15) = 4;
  return 0;
}

