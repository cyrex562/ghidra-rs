
int FUN_14002d6f0(longlong *param_1,uint param_2,longlong *param_3,uint *param_4)

{
  undefined8 *puVar1;
  uint uVar2;
  undefined8 uVar3;
  uint *puVar4;
  int iVar5;
  longlong lVar6;
  undefined1 uVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  longlong local_40;
  uint local_38;
  char local_31;
  
  if (*(char *)((longlong)param_1 + 0x21) == '\0') {
LAB_14002d799:
    iVar8 = (**(code **)(*param_1 + 0x108))
                      (*param_1,param_2,&local_40,(param_3 == (longlong *)0x0) * '\x02');
    if (iVar8 == 0) {
      lVar6 = *(longlong *)(local_40 + 0x10);
      if (param_2 == *(uint *)(lVar6 + 4)) {
        puVar4 = *(uint **)(lVar6 + 0x50);
      }
      else {
        puVar4 = *(uint **)(local_40 + 8);
        *(uint **)(lVar6 + 0x50) = puVar4;
        *(longlong *)(lVar6 + 0x70) = local_40;
        *(longlong **)(lVar6 + 0x48) = param_1;
        *(uint *)(lVar6 + 4) = param_2;
        uVar7 = 100;
        if (param_2 != 1) {
          uVar7 = 0;
        }
        *(undefined1 *)(lVar6 + 9) = uVar7;
      }
      uVar9 = *puVar4;
      uVar10 = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
      iVar8 = 0;
      goto LAB_14002d831;
    }
  }
  else {
    uVar9 = param_2;
    do {
      uVar10 = uVar9;
      uVar9 = uVar10 + 1;
      uVar2 = 0;
      if (1 < uVar9) {
        iVar8 = (uVar10 - 1) - (uVar10 - 1) % (*(uint *)(param_1 + 7) / 5 + 1);
        uVar2 = iVar8 + (uint)(iVar8 + 1U == DAT_14011ca20 / *(uint *)((longlong)param_1 + 0x34)) +
                2;
      }
    } while ((uVar9 == uVar2) || (uVar10 == DAT_14011ca20 / *(uint *)((longlong)param_1 + 0x34)));
    uVar10 = uVar10 + 1;
    if (*(uint *)(param_1 + 8) < uVar10) goto LAB_14002d799;
    uVar3 = FUN_14002d8b0(param_1,uVar10,&local_31,&local_38);
    iVar8 = (int)uVar3;
    if ((iVar8 == 0) && (local_31 == '\x04')) {
      if (local_38 == param_2) {
        iVar8 = 0x65;
        lVar6 = 0;
        goto LAB_14002d831;
      }
      goto LAB_14002d799;
    }
    if (iVar8 == 0) goto LAB_14002d799;
  }
  lVar6 = 0;
  uVar10 = 0;
LAB_14002d831:
  *param_4 = uVar10;
  if (param_3 == (longlong *)0x0) {
    if (lVar6 != 0) {
      puVar1 = *(undefined8 **)(lVar6 + 0x70);
      if ((*(byte *)((longlong)puVar1 + 0x34) & 0x20) == 0) {
        FUN_1400208a0(puVar1);
      }
      else {
        lVar6 = puVar1[5];
        *(int *)(lVar6 + 0x98) = *(int *)(lVar6 + 0x98) + -1;
        puVar1[4] = *(undefined8 *)(lVar6 + 0xa8);
        *(undefined8 **)(lVar6 + 0xa8) = puVar1;
        (**(code **)(**(longlong **)(lVar6 + 0x48) + 0x90))
                  (*(longlong **)(lVar6 + 0x48),
                   (ulonglong)(*(int *)(puVar1 + 6) - 1) * *(longlong *)(lVar6 + 0xc0),puVar1[1]);
      }
    }
  }
  else {
    *param_3 = lVar6;
  }
  iVar5 = 0;
  if (iVar8 != 0x65) {
    iVar5 = iVar8;
  }
  return iVar5;
}

