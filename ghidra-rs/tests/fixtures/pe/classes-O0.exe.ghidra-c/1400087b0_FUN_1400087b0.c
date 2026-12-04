
void FUN_1400087b0(ulonglong *param_1,undefined8 param_2,ulonglong param_3,undefined **param_4)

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
  byte bVar13;
  byte *in_RDX;
  ulonglong uVar14;
  byte *pbVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  undefined **ppuVar18;
  byte *unaff_R12;
  ulonglong unaff_R13;
  ulonglong uVar19;
  undefined **ppuVar20;
  undefined8 in_XMM3_Qa;
  byte *local_58;
  undefined **local_50;
  undefined **local_48;
  
  if (param_1 == (ulonglong *)0x0) {
    uVar5 = 0;
    FUN_140007990((ulonglong *)0x0);
                    /* WARNING: Subroutine does not return */
    FUN_140005b00(uVar5,in_RDX,param_3,param_4);
  }
  FUN_140007990(param_1);
  uVar5 = FUN_140007910(param_1);
  if ((char)uVar5 == '\0') {
    puVar6 = FUN_140005b90();
    uVar16 = 0;
    puVar7 = FUN_140005af0();
    ppuVar20 = (undefined **)0x0;
  }
  else {
    ppuVar20 = (undefined **)(param_1 + -0xc);
    puVar7 = (undefined *)param_1[-8];
    puVar6 = (undefined *)param_1[-7];
    unaff_R13 = (ulonglong)*(int *)((longlong)param_1 + -0x24);
    unaff_R12 = (byte *)param_1[-3];
    uVar16 = param_1[-2];
  }
  puVar8 = (ulonglong *)FUN_140005b50(puVar7,in_RDX,param_3,param_4);
  FUN_140007990(puVar8);
  if ((char)uVar5 != '\0') {
    local_58 = unaff_R12 + 1;
    uVar14 = (ulonglong)*unaff_R12;
    uVar17 = uVar16;
    FUN_1400089f0((longlong *)&local_58,*unaff_R12,uVar16);
    bVar1 = *local_58;
    in_RDX = local_58;
    uVar19 = unaff_R13;
    ppuVar11 = ppuVar20;
    if (bVar1 != 0xff) goto LAB_140008863;
    do {
      FUN_140005ba0(puVar6,uVar14,uVar17,param_4);
      uVar19 = unaff_R13;
      ppuVar11 = ppuVar20;
LAB_140008863:
      in_RDX = in_RDX + 1;
      bVar13 = 0;
      unaff_R13 = 0;
      do {
        bVar2 = *in_RDX;
        uVar14 = (ulonglong)(uint)bVar2;
        in_RDX = in_RDX + 1;
        unaff_R13 = unaff_R13 | (ulonglong)(bVar2 & 0x7f) << (bVar13 & 0x3f);
        bVar13 = bVar13 + 7;
      } while ((char)bVar2 < '\0');
      local_58 = in_RDX;
      plVar9 = (longlong *)FUN_140038b50();
      ppuVar3 = (undefined **)*plVar9;
      ppuVar20 = (undefined **)0x0;
      local_48 = ppuVar11;
    } while (ppuVar3 == (undefined **)0x0);
    ppuVar20 = ppuVar3 + 0xc;
    uVar5 = FUN_140007910((ulonglong *)ppuVar20);
    in_RDX = in_RDX + unaff_R13;
    if (((byte)uVar5 & ppuVar3 != local_48) == 1) {
      local_48 = (undefined **)ppuVar3[2];
      lVar10 = FUN_140007900(ppuVar3 + 0xc);
      if (lVar10 == 0x434c4e47432b2b01) {
        ppuVar11 = (undefined **)ppuVar3[1];
      }
      else {
        ppuVar11 = ppuVar3 + 0x14;
      }
      uVar17 = (ulonglong)(uint)bVar1;
      pbVar15 = in_RDX;
      ppuVar18 = local_48;
      bVar4 = FUN_140008b30(uVar19,(longlong)in_RDX,uVar17,(longlong)local_48,(longlong)ppuVar11,
                            param_1,uVar16);
      if (!bVar4) {
        *(int *)(ppuVar3 + 7) = -*(int *)(ppuVar3 + 7);
        *(int *)(plVar9 + 1) = (int)plVar9[1] + 1;
        FUN_140007c20();
        FUN_140007c20();
        FUN_140007990((ulonglong *)ppuVar20);
        FUN_140007dc0((ulonglong *)ppuVar20,(ulonglong)pbVar15,uVar17,ppuVar18);
        FUN_140005a40();
        uVar5 = FUN_140007c20();
                    /* WARNING: Subroutine does not return */
        FUN_140011400(uVar5,param_2,uVar17,in_XMM3_Qa);
      }
    }
    ppuVar20 = &PTR_FUN_140058b08;
    local_50 = &PTR_FUN_140058b08;
    param_4 = &PTR_PTR_140058b20;
    param_3 = (ulonglong)(uint)bVar1;
    bVar4 = FUN_140008b30(uVar19,(longlong)in_RDX,param_3,0x140058b20,(longlong)&local_50,param_1,
                          uVar16);
    if (!bVar4) goto LAB_140008969;
    FUN_140005a40();
  }
  FUN_140007c20();
  FUN_140005ba0(puVar6,in_RDX,param_3,param_4);
LAB_140008969:
  FUN_140007c20();
  pauVar12 = FUN_140007930(8,in_RDX,param_3,param_4);
  *(undefined ***)*pauVar12 = ppuVar20;
                    /* WARNING: Subroutine does not return */
  FUN_140007b90((longlong)pauVar12,&PTR_PTR_140058b20,FUN_140005a40,param_4);
}

