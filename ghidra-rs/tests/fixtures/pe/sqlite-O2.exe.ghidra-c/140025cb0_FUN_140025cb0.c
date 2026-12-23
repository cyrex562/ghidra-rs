
int FUN_140025cb0(longlong param_1,undefined8 param_2,longlong *param_3,longlong *param_4)

{
  undefined8 *puVar1;
  longlong lVar2;
  int iVar3;
  longlong lVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  uint uVar8;
  longlong *plVar9;
  uint uVar10;
  
  puVar1 = *(undefined8 **)(param_1 + 0x110);
  uVar10 = *(uint *)(param_1 + 0xb8);
  uVar6 = (ulonglong)uVar10;
  uVar8 = *(uint *)(param_1 + 0xc0);
  if (uVar10 < *(uint *)(param_1 + 0xc0)) {
    uVar8 = uVar10;
  }
  uVar10 = *(uint *)(param_1 + 0x80);
  uVar7 = (ulonglong)(int)uVar10;
  if (0 < (longlong)uVar7) {
    lVar4 = *(longlong *)(param_1 + 0x78);
    if (uVar10 == 1) {
      param_3 = (longlong *)0x0;
    }
    else {
      param_4 = (longlong *)(ulonglong)(uVar10 & 0x7ffffffe);
      plVar9 = (longlong *)(lVar4 + 0x40);
      param_3 = (longlong *)0x0;
      do {
        if (plVar9[-7] == 0) {
          plVar9[-7] = *(longlong *)(param_1 + 0x60);
          lVar2 = *plVar9;
        }
        else {
          lVar2 = *plVar9;
        }
        if (lVar2 == 0) {
          *plVar9 = *(longlong *)(param_1 + 0x60);
        }
        param_3 = (longlong *)((longlong)param_3 + 2);
        plVar9 = plVar9 + 0xe;
      } while (param_4 != param_3);
      if ((uVar7 & 1) == 0) goto LAB_140025d63;
    }
    uVar7 = (longlong)param_3 * 0x38;
    if (*(longlong *)(lVar4 + 8 + uVar7) == 0) {
      lVar4 = lVar4 + uVar7;
      uVar7 = *(ulonglong *)(param_1 + 0x60);
      *(ulonglong *)(lVar4 + 8) = uVar7;
    }
  }
LAB_140025d63:
  if (*(longlong *)(param_1 + 0x60) == 0) {
    lVar4 = 0;
  }
  else {
    uVar7 = *(longlong *)(param_1 + 0x60) - 1;
    if (uVar7 >> 0x20 == 0) {
      uVar5 = (uVar7 & 0xffffffff) / uVar6;
      uVar7 = (uVar7 & 0xffffffff) % uVar6;
    }
    else {
      uVar5 = (longlong)uVar7 / (longlong)uVar6;
      uVar7 = (longlong)uVar7 % (longlong)uVar6;
    }
    lVar4 = (uVar5 + 1) * uVar6;
  }
  *(longlong *)(param_1 + 0x60) = lVar4;
  *(longlong *)(param_1 + 0x68) = lVar4;
  if ((*(char *)(param_1 + 0xb) == '\0') && (*(char *)(param_1 + 9) != '\x04')) {
    lVar4 = **(longlong **)(param_1 + 0x48);
    if ((lVar4 == 0) ||
       (uVar6 = (**(code **)(lVar4 + 0x60))(*(longlong **)(param_1 + 0x48),uVar7),
       (uVar6 & 0x200) == 0)) {
      *(undefined4 *)(puVar1 + 1) = 0;
      *puVar1 = 0;
      goto LAB_140025dde;
    }
  }
  *puVar1 = 0xd763a120f905d5d9;
  *(undefined4 *)(puVar1 + 1) = 0xffffffff;
LAB_140025dde:
  FUN_140006080(4,param_1 + 0x38,param_3,(longlong)param_4);
  uVar10 = *(uint *)(param_1 + 0x38);
  *(uint *)((longlong)puVar1 + 0xc) =
       uVar10 >> 0x18 | (uVar10 & 0xff0000) >> 8 | (uVar10 & 0xff00) << 8 | uVar10 << 0x18;
  uVar10 = *(uint *)(param_1 + 0x24);
  *(uint *)(puVar1 + 2) =
       uVar10 >> 0x18 | (uVar10 & 0xff0000) >> 8 | (uVar10 & 0xff00) << 8 | uVar10 << 0x18;
  uVar10 = *(uint *)(param_1 + 0xb8);
  *(uint *)((longlong)puVar1 + 0x14) =
       uVar10 >> 0x18 | (uVar10 & 0xff0000) >> 8 | (uVar10 & 0xff00) << 8 | uVar10 << 0x18;
  uVar10 = *(uint *)(param_1 + 0xc0);
  *(uint *)(puVar1 + 3) =
       uVar10 >> 0x18 | (uVar10 & 0xff0000) >> 8 | (uVar10 & 0xff00) << 8 | uVar10 << 0x18;
  FUN_1400d1de0((undefined1 (*) [16])((longlong)puVar1 + 0x1c),0,(ulonglong)uVar8 - 0x1c);
  uVar10 = -uVar8;
  do {
    uVar10 = uVar10 + uVar8;
    if (*(uint *)(param_1 + 0xb8) <= uVar10) {
      return 0;
    }
    iVar3 = (**(code **)(**(longlong **)(param_1 + 0x50) + 0x18))
                      (*(longlong **)(param_1 + 0x50),puVar1,uVar8,*(undefined8 *)(param_1 + 0x60));
    *(longlong *)(param_1 + 0x60) = *(longlong *)(param_1 + 0x60) + (ulonglong)uVar8;
  } while (iVar3 == 0);
  return iVar3;
}

