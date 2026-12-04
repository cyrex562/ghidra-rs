
undefined * FUN_140006600(longlong *param_1,longlong *param_2,longlong *param_3)

{
  uint uVar1;
  char *pcVar2;
  longlong *plVar3;
  longlong *plVar4;
  int iVar5;
  undefined *puVar6;
  undefined4 extraout_var;
  longlong lVar7;
  undefined4 extraout_var_00;
  undefined8 uVar8;
  char *_Str1;
  longlong lVar9;
  longlong *local_90;
  undefined8 local_88;
  longlong local_80;
  undefined8 local_78;
  longlong local_70;
  undefined8 uStack_68;
  undefined8 local_60;
  undefined7 uStack_58;
  undefined1 local_51;
  undefined7 uStack_50;
  undefined8 uStack_49;
  undefined1 local_41;
  undefined8 local_40;
  
  pcVar2 = (char *)param_2[1];
  puVar6 = &DAT_140058ed0;
  if ((pcVar2 == "Dn") || (((*pcVar2 == 'D' && (pcVar2[1] == 'n')) && (pcVar2[2] == '\0')))) {
    *param_3 = 0;
    return &DAT_140058e01;
  }
  uVar1 = *(uint *)(param_1 + 2);
  if ((uVar1 & 0x18) == 0) {
    puVar6 = (undefined *)FUN_140005f70(param_2,&PTR_PTR_140058be8,(longlong *)&PTR_PTR_140058c88,0)
    ;
    if (puVar6 == (undefined *)0x0) goto LAB_1400066b8;
    if ((puVar6[0x10] & 0x18) != 0) goto LAB_140006650;
    _Str1 = (char *)param_1[1];
    if (_Str1 == pcVar2) goto LAB_140006665;
  }
  else {
LAB_140006650:
    if (param_1 == param_2) goto LAB_140006665;
    _Str1 = (char *)param_1[1];
  }
  iVar5 = strcmp(_Str1,pcVar2);
  puVar6 = (undefined *)CONCAT44(extraout_var,iVar5);
  if (iVar5 != 0) {
LAB_1400066b8:
    lVar7 = FUN_140005f70(param_2,&PTR_PTR_140058be8,(longlong *)&PTR_PTR_140058cc8,0);
    if (lVar7 != 0) {
      if ((longlong *)*param_3 == (longlong *)0x0) {
        lVar9 = 0;
      }
      else {
        lVar9 = *(longlong *)*param_3;
        *param_3 = lVar9;
      }
      if (((~uVar1 & *(uint *)(lVar7 + 0x10) & 7) == 0) &&
         ((~*(uint *)(lVar7 + 0x10) & uVar1 & 0x60) == 0)) {
        plVar3 = (longlong *)param_1[3];
        plVar4 = *(longlong **)(lVar7 + 0x18);
        pcVar2 = (char *)plVar3[1];
        if (pcVar2 == (char *)plVar4[1]) {
          return (undefined *)CONCAT71((int7)((ulonglong)lVar7 >> 8),1);
        }
        iVar5 = strcmp(pcVar2,(char *)plVar4[1]);
        if (iVar5 == 0) {
          return (undefined *)CONCAT71((int7)(CONCAT44(extraout_var_00,iVar5) >> 8),1);
        }
        if ((pcVar2 == "v") || ((*pcVar2 == 'v' && (pcVar2[1] == '\0')))) {
          lVar7 = FUN_140005f70(plVar4,&PTR_PTR_140058be8,(longlong *)&PTR_PTR_140058d08,0);
          return (undefined *)CONCAT71((int7)((ulonglong)lVar7 >> 8),lVar7 == 0);
        }
        lVar7 = FUN_140005f70(plVar3,&PTR_PTR_140058be8,(longlong *)&PTR_PTR_140058cc8,0);
        if (lVar7 == 0) {
          lVar7 = FUN_140005f70(plVar3,&PTR_PTR_140058be8,(longlong *)&PTR_PTR_140058d48,0);
          if (lVar7 == 0) {
            local_80 = FUN_140005f70(plVar3,&PTR_PTR_140058be8,(longlong *)&PTR_PTR_140058c48,0);
            if ((local_80 != 0) &&
               (local_90 = (longlong *)
                           FUN_140005f70(plVar4,&PTR_PTR_140058be8,(longlong *)&PTR_PTR_140058c48,0)
               , local_90 != (longlong *)0x0)) {
              local_41 = lVar9 != 0;
              local_88 = 0;
              local_78 = 0xffffffffffffffff;
              uStack_50 = 0;
              local_70 = 0;
              uStack_68 = 0;
              local_60 = 0;
              uStack_58 = 0;
              local_51 = 0;
              local_40 = 0;
              uStack_49 = 0x100;
              uVar8 = (**(code **)(*local_90 + 0x38))(local_90,&local_90,lVar9,1);
              puVar6 = (undefined *)CONCAT71((int7)((ulonglong)uVar8 >> 8),(int)local_60 == 1);
              if ((int)local_60 != 1) {
                return puVar6;
              }
              lVar7 = 0;
              if (lVar9 != 0) {
                lVar7 = local_70;
              }
              *param_3 = lVar7;
              return puVar6;
            }
          }
          else if ((uVar1 & 1) != 0) {
            puVar6 = (undefined *)FUN_1400069c0(lVar7,plVar4);
            return puVar6;
          }
        }
        else if ((uVar1 & 1) != 0) {
          puVar6 = (undefined *)FUN_1400068c0(lVar7,plVar4);
          return puVar6;
        }
      }
    }
    return (undefined *)0x0;
  }
LAB_140006665:
  if ((longlong *)*param_3 != (longlong *)0x0) {
    *param_3 = *(longlong *)*param_3;
  }
  return (undefined *)CONCAT71((int7)((ulonglong)puVar6 >> 8),1);
}

