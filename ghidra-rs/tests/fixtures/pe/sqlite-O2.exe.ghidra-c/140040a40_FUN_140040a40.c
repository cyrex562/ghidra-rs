
ulonglong FUN_140040a40(longlong *param_1,uint *param_2,uint param_3)

{
  longlong lVar1;
  longlong *plVar2;
  longlong lVar3;
  undefined8 *puVar4;
  uint uVar5;
  ulonglong uVar6;
  undefined4 extraout_var;
  undefined4 extraout_var_00;
  char cVar7;
  char *pcVar8;
  char **ppcVar9;
  int iVar10;
  longlong *plVar11;
  uint uVar12;
  uint uVar13;
  ulonglong uVar14;
  longlong local_78;
  longlong *local_70;
  char *local_68;
  uint local_5c;
  uint local_58;
  uint local_54;
  char *local_50;
  uint local_48;
  byte local_41;
  
  lVar1 = *param_1;
  plVar2 = (longlong *)param_1[1];
  plVar2[1] = lVar1;
  if (*(char *)((longlong)plVar2 + 0x21) == '\0') {
    uVar6 = FUN_14002db10(plVar2,(longlong *)&local_50,&local_58,(longlong *)0x1,'\0');
    if ((int)uVar6 != 0) {
      return uVar6;
    }
    local_48 = 0;
    pcVar8 = local_50;
LAB_140040b08:
    FUN_14002bce0(pcVar8,(param_3 & 1) * 3 + 10);
    puVar4 = *(undefined8 **)(pcVar8 + 0x70);
    if (puVar4 != (undefined8 *)0x0) {
      if ((*(byte *)((longlong)puVar4 + 0x34) & 0x20) == 0) {
        FUN_1400208a0(puVar4);
      }
      else {
        lVar1 = puVar4[5];
        *(int *)(lVar1 + 0x98) = *(int *)(lVar1 + 0x98) + -1;
        puVar4[4] = *(undefined8 *)(lVar1 + 0xa8);
        *(undefined8 **)(lVar1 + 0xa8) = puVar4;
        (**(code **)(**(longlong **)(lVar1 + 0x48) + 0x90))
                  (*(longlong **)(lVar1 + 0x48),
                   (ulonglong)(*(int *)(puVar4 + 6) - 1) * *(longlong *)(lVar1 + 0xc0),puVar4[1]);
      }
    }
    *param_2 = local_58;
    return 0;
  }
  for (lVar3 = plVar2[2]; lVar3 != 0; lVar3 = *(longlong *)(lVar3 + 0x28)) {
    *(byte *)(lVar3 + 1) = *(byte *)(lVar3 + 1) & 0xfb;
  }
  plVar2[1] = lVar1;
  uVar12 = *(uint *)(*(longlong *)(plVar2[3] + 0x50) + 0x34);
  uVar12 = uVar12 >> 0x18 | (uVar12 & 0xff0000) >> 8 | (uVar12 & 0xff00) << 8 | uVar12 << 0x18;
  if (*(uint *)(plVar2 + 8) < uVar12) {
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x12501)
    ;
    return 0xb;
  }
  do {
    uVar13 = uVar12;
    uVar12 = uVar13 + 1;
    uVar5 = 0;
    if (1 < uVar12) {
      iVar10 = (uVar13 - 1) - (uVar13 - 1) % (*(uint *)(plVar2 + 7) / 5 + 1);
      uVar5 = iVar10 + (uint)(iVar10 + 1U == DAT_14011ca20 / *(uint *)((longlong)plVar2 + 0x34)) + 2
      ;
    }
  } while ((uVar12 == uVar5) || (uVar13 == DAT_14011ca20 / *(uint *)((longlong)plVar2 + 0x34)));
  uVar12 = uVar13 + 1;
  local_70 = param_1;
  local_58 = uVar12;
  uVar6 = FUN_14002db10(plVar2,(longlong *)&local_68,&local_5c,(longlong *)(ulonglong)uVar12,'\x01')
  ;
  local_48 = (uint)uVar6;
  if (local_48 != 0) {
    return uVar6;
  }
  if (local_5c - 1 == uVar13) {
    local_50 = local_68;
    local_48 = 0;
    pcVar8 = local_68;
  }
  else {
    local_41 = 0;
    local_54 = 0;
    if ((byte *)plVar2[2] == (byte *)0x0) {
      uVar6 = 0;
    }
    else {
      uVar5 = FUN_14002cfc0((byte *)plVar2[2],0,(byte *)0x0);
      uVar6 = CONCAT44(extraout_var_00,uVar5);
    }
    if (local_68 != (char *)0x0) {
      uVar6 = uVar6 & 0xffffffff;
      puVar4 = *(undefined8 **)(local_68 + 0x70);
      if ((*(byte *)((longlong)puVar4 + 0x34) & 0x20) == 0) {
        FUN_1400208a0(puVar4);
      }
      else {
        lVar1 = puVar4[5];
        *(int *)(lVar1 + 0x98) = *(int *)(lVar1 + 0x98) + -1;
        puVar4[4] = *(undefined8 *)(lVar1 + 0xa8);
        *(undefined8 **)(lVar1 + 0xa8) = puVar4;
        (**(code **)(**(longlong **)(lVar1 + 0x48) + 0x90))
                  (*(longlong **)(lVar1 + 0x48),
                   (ulonglong)(*(int *)(puVar4 + 6) - 1) * *(longlong *)(lVar1 + 0xc0),puVar4[1]);
      }
    }
    if ((int)uVar6 != 0) {
      return uVar6;
    }
    uVar6 = (**(code **)(*plVar2 + 0x108))(*plVar2,uVar12,&local_78,0);
    if ((int)uVar6 != 0) {
      return uVar6;
    }
    pcVar8 = *(char **)(local_78 + 0x10);
    if (*(int *)(pcVar8 + 4) - 1U != uVar13) {
      *(undefined8 *)(pcVar8 + 0x50) = *(undefined8 *)(local_78 + 8);
      *(longlong *)(pcVar8 + 0x70) = local_78;
      *(longlong **)(pcVar8 + 0x48) = plVar2;
      *(uint *)(pcVar8 + 4) = uVar12;
      cVar7 = 'd';
      if (uVar13 != 0) {
        cVar7 = '\0';
      }
      pcVar8[9] = cVar7;
    }
    local_50 = pcVar8;
    uVar6 = FUN_14002d8b0(plVar2,uVar12,(char *)&local_41,&local_54);
    if ((byte)(local_41 - 1) < 2) {
      uVar14 = 0xb;
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                    0x12531);
LAB_140040e31:
      FUN_14002da50((longlong)pcVar8);
      return uVar14;
    }
    uVar14 = uVar6 & 0xffffffff;
    if ((int)uVar6 != 0) goto LAB_140040e31;
    uVar6 = FUN_14002e780(plVar2,pcVar8,(ulonglong)local_41,(longlong *)(ulonglong)local_54,local_5c
                          ,0);
    FUN_14002da50((longlong)pcVar8);
    if ((int)uVar6 != 0) {
      return uVar6 & 0xffffffff;
    }
    ppcVar9 = &local_50;
    uVar14 = (ulonglong)uVar12;
    plVar11 = (longlong *)0x0;
    uVar6 = FUN_14002b630(plVar2,uVar14,(longlong *)ppcVar9);
    pcVar8 = local_50;
    if ((int)uVar6 != 0) {
      return uVar6;
    }
    local_48 = FUN_14000bb90(*(longlong *)(local_50 + 0x70),uVar14,ppcVar9,plVar11);
    if (local_48 != 0) {
      uVar14 = (ulonglong)local_48;
      goto LAB_140040e31;
    }
  }
  plVar11 = (longlong *)0x0;
  FUN_14002f2c0(plVar2,uVar12,'\x01',0,&local_48);
  uVar6 = (ulonglong)local_48;
  if (local_48 == 0) {
    local_48 = FUN_14000b8c0(local_70,4,(ulonglong)uVar12,plVar11);
    uVar6 = CONCAT44(extraout_var,local_48);
    if (local_48 == 0) goto LAB_140040b08;
  }
  if (pcVar8 == (char *)0x0) {
    return uVar6;
  }
  puVar4 = *(undefined8 **)(pcVar8 + 0x70);
  if ((*(byte *)((longlong)puVar4 + 0x34) & 0x20) == 0) {
    FUN_1400208a0(puVar4);
    return uVar6 & 0xffffffff;
  }
  lVar1 = puVar4[5];
  *(int *)(lVar1 + 0x98) = *(int *)(lVar1 + 0x98) + -1;
  puVar4[4] = *(undefined8 *)(lVar1 + 0xa8);
  *(undefined8 **)(lVar1 + 0xa8) = puVar4;
  (**(code **)(**(longlong **)(lVar1 + 0x48) + 0x90))
            (*(longlong **)(lVar1 + 0x48),
             (ulonglong)(*(int *)(puVar4 + 6) - 1) * *(longlong *)(lVar1 + 0xc0),puVar4[1]);
  return uVar6 & 0xffffffff;
}

