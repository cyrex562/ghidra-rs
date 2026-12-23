
void FUN_140030c50(longlong param_1,uint param_2)

{
  uint uVar1;
  undefined8 *puVar2;
  bool bVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  longlong *plVar6;
  longlong lVar7;
  longlong lVar8;
  bool bVar9;
  
  if (DAT_14011ea70 != (code *)0x0) {
    (*DAT_14011ea70)();
  }
  uVar1 = *(uint *)(param_1 + 0x28);
  uVar4 = (ulonglong)(int)uVar1;
  if (0 < (longlong)uVar4) {
    lVar7 = *(longlong *)(param_1 + 0x20);
    if (uVar1 == 1) {
      uVar5 = 0;
    }
    else {
      plVar6 = (longlong *)(lVar7 + 0x28);
      uVar5 = 0;
      do {
        puVar2 = (undefined8 *)plVar6[-4];
        if (puVar2 != (undefined8 *)0x0) {
          *(undefined8 *)(puVar2[1] + 8) = *puVar2;
        }
        puVar2 = (undefined8 *)*plVar6;
        if (puVar2 != (undefined8 *)0x0) {
          *(undefined8 *)(puVar2[1] + 8) = *puVar2;
        }
        uVar5 = uVar5 + 2;
        plVar6 = plVar6 + 8;
      } while ((uVar1 & 0x7ffffffe) != uVar5);
      if ((uVar4 & 1) == 0) goto LAB_140030cf3;
    }
    puVar2 = *(undefined8 **)(lVar7 + 8 + uVar5 * 0x20);
    if (puVar2 != (undefined8 *)0x0) {
      *(undefined8 *)(puVar2[1] + 8) = *puVar2;
    }
  }
LAB_140030cf3:
  if ((*(byte *)(param_1 + 0x2c) & 1) == 0) {
    bVar9 = false;
  }
  else {
    bVar9 = *(char *)(param_1 + 0xc5) == '\0';
  }
  if ((int)uVar1 < 1) {
    bVar3 = true;
  }
  else {
    bVar3 = false;
    lVar7 = 8;
    lVar8 = 0;
    do {
      plVar6 = *(longlong **)(*(longlong *)(param_1 + 0x20) + lVar7);
      if (plVar6 != (longlong *)0x0) {
        if ((char)plVar6[2] == '\x02') {
          bVar3 = true;
        }
        FUN_14000c500(plVar6,param_2,(uint)(bVar9 ^ 1));
        uVar4 = (ulonglong)*(uint *)(param_1 + 0x28);
      }
      lVar8 = lVar8 + 1;
      lVar7 = lVar7 + 0x20;
    } while (lVar8 < (int)uVar4);
    bVar3 = !bVar3;
  }
  FUN_140032310(param_1,0x88);
  if (DAT_14011ea78 != (code *)0x0) {
    (*DAT_14011ea78)();
  }
  if (bVar9 != false) {
    for (lVar7 = *(longlong *)(param_1 + 8); lVar7 != 0; lVar7 = *(longlong *)(lVar7 + 0x10)) {
      *(uint *)(lVar7 + 0xd0) = *(uint *)(lVar7 + 0xd0) & 0xfffffffc | 1;
    }
    FUN_14000b960(param_1);
  }
  *(undefined8 *)(param_1 + 0x2f0) = 0;
  *(undefined8 *)(param_1 + 0x2f8) = 0;
  *(uint *)(param_1 + 0x31) = *(uint *)(param_1 + 0x31) & 0xfdfff7ff;
  if ((*(code **)(param_1 + 0x130) == (code *)0x0) ||
     ((bVar3 && (*(char *)(param_1 + 0x61) != '\0')))) {
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x000140030e22. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(param_1 + 0x130))(*(undefined8 *)(param_1 + 0x128));
  return;
}

