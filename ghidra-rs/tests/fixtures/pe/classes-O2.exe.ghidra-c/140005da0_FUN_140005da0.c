
void FUN_140005da0(ulonglong *param_1,byte *param_2,undefined8 param_3,undefined **param_4)

{
  byte bVar1;
  byte bVar2;
  undefined **ppuVar3;
  bool bVar4;
  undefined8 uVar5;
  undefined *puVar6;
  undefined *puVar7;
  ulonglong *puVar8;
  longlong *plVar9;
  longlong lVar10;
  undefined **ppuVar11;
  undefined1 (*pauVar12) [16];
  undefined8 *puVar13;
  byte bVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  ulonglong in_R8;
  ulonglong uVar17;
  undefined **ppuVar18;
  byte *unaff_R12;
  byte *pbVar19;
  ulonglong unaff_R13;
  ulonglong uVar20;
  undefined **ppuVar21;
  byte *local_58;
  undefined **local_50;
  undefined **local_48;
  
  if (param_1 == (ulonglong *)0x0) {
    uVar5 = 0;
    FUN_140004f80((ulonglong *)0x0);
                    /* WARNING: Subroutine does not return */
    FUN_1400030f0(uVar5,param_2,in_R8,param_4);
  }
  FUN_140004f80(param_1);
  uVar5 = FUN_140004f00(param_1);
  if ((char)uVar5 == '\0') {
    puVar6 = FUN_140003180();
    uVar16 = 0;
    puVar7 = FUN_1400030e0();
    ppuVar21 = (undefined **)0x0;
  }
  else {
    ppuVar21 = (undefined **)(param_1 + -0xc);
    puVar7 = (undefined *)param_1[-8];
    puVar6 = (undefined *)param_1[-7];
    unaff_R13 = (ulonglong)*(int *)((longlong)param_1 + -0x24);
    unaff_R12 = (byte *)param_1[-3];
    uVar16 = param_1[-2];
  }
  puVar8 = (ulonglong *)FUN_140003140(puVar7,param_2,in_R8,param_4);
  FUN_140004f80(puVar8);
  if ((char)uVar5 != '\0') {
    local_58 = unaff_R12 + 1;
    uVar15 = (ulonglong)*unaff_R12;
    uVar17 = uVar16;
    FUN_140005fe0((longlong *)&local_58,*unaff_R12,uVar16);
    bVar1 = *local_58;
    pbVar19 = local_58;
    uVar20 = unaff_R13;
    ppuVar11 = ppuVar21;
    if (bVar1 != 0xff) goto LAB_140005e53;
    do {
      FUN_140003190(puVar6,uVar15,uVar17,param_4);
      uVar20 = unaff_R13;
      ppuVar11 = ppuVar21;
LAB_140005e53:
      pbVar19 = pbVar19 + 1;
      bVar14 = 0;
      unaff_R13 = 0;
      do {
        bVar2 = *pbVar19;
        uVar15 = (ulonglong)(uint)bVar2;
        pbVar19 = pbVar19 + 1;
        unaff_R13 = unaff_R13 | (ulonglong)(bVar2 & 0x7f) << (bVar14 & 0x3f);
        bVar14 = bVar14 + 7;
      } while ((char)bVar2 < '\0');
      local_58 = pbVar19;
      plVar9 = (longlong *)FUN_140036100();
      ppuVar3 = (undefined **)*plVar9;
      ppuVar21 = (undefined **)0x0;
      local_48 = ppuVar11;
    } while (ppuVar3 == (undefined **)0x0);
    ppuVar21 = ppuVar3 + 0xc;
    uVar5 = FUN_140004f00((ulonglong *)ppuVar21);
    param_2 = pbVar19 + unaff_R13;
    if (((byte)uVar5 & ppuVar3 != local_48) == 1) {
      local_48 = (undefined **)ppuVar3[2];
      lVar10 = FUN_140004ef0(ppuVar3 + 0xc);
      if (lVar10 == 0x434c4e47432b2b01) {
        ppuVar11 = (undefined **)ppuVar3[1];
      }
      else {
        ppuVar11 = ppuVar3 + 0x14;
      }
      uVar17 = (ulonglong)(uint)bVar1;
      pbVar19 = param_2;
      ppuVar18 = local_48;
      bVar4 = FUN_140006120(uVar20,(longlong)param_2,uVar17,(longlong)local_48,(longlong)ppuVar11,
                            param_1,uVar16);
      if (!bVar4) {
        *(int *)(ppuVar3 + 7) = -*(int *)(ppuVar3 + 7);
        *(int *)(plVar9 + 1) = (int)plVar9[1] + 1;
        FUN_140005210();
        FUN_140005210();
        FUN_140004f80((ulonglong *)ppuVar21);
        puVar13 = (undefined8 *)
                  FUN_1400053b0((ulonglong *)ppuVar21,(ulonglong)pbVar19,uVar17,ppuVar18);
        FUN_140003030();
        FUN_140005210();
                    /* WARNING: Subroutine does not return */
        FUN_14000e9f0(puVar13,pbVar19,param_3,ppuVar18);
      }
    }
    ppuVar21 = &PTR_FUN_140055aa8;
    local_50 = &PTR_FUN_140055aa8;
    param_4 = &PTR_PTR_140055ac0;
    in_R8 = (ulonglong)(uint)bVar1;
    bVar4 = FUN_140006120(uVar20,(longlong)param_2,in_R8,0x140055ac0,(longlong)&local_50,param_1,
                          uVar16);
    if (!bVar4) goto LAB_140005f59;
    FUN_140003030();
  }
  FUN_140005210();
  FUN_140003190(puVar6,param_2,in_R8,param_4);
LAB_140005f59:
  FUN_140005210();
  pauVar12 = FUN_140004f20(8,param_2,in_R8,param_4);
  *(undefined ***)*pauVar12 = ppuVar21;
                    /* WARNING: Subroutine does not return */
  FUN_140005180((longlong)pauVar12,&PTR_PTR_140055ac0,FUN_140003030,param_4);
}

