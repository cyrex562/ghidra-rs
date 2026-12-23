
bool __thiscall
__cxxabiv1::__pointer_type_info::can_catch
          (__pointer_type_info *this,__shim_type_info *param_1,void **param_2)

{
  uint uVar1;
  char *pcVar2;
  void *pvVar3;
  __shim_type_info *p_Var4;
  bool bVar5;
  int iVar6;
  void *pvVar7;
  __pointer_type_info *this_00;
  __pointer_to_member_type_info *this_01;
  char *_Str1;
  void *pvVar8;
  longlong *local_90;
  undefined8 local_88;
  void *local_80;
  undefined8 local_78;
  void *local_70;
  undefined8 uStack_68;
  undefined8 local_60;
  undefined7 uStack_58;
  undefined1 local_51;
  undefined7 uStack_50;
  undefined8 uStack_49;
  undefined1 local_41;
  undefined8 local_40;
  
  pcVar2 = *(char **)&param_1->field_0x8;
  if ((pcVar2 == "Dn") || (((*pcVar2 == 'D' && (pcVar2[1] == 'n')) && (pcVar2[2] == '\0')))) {
    *param_2 = (void *)0x0;
    return true;
  }
  uVar1 = *(uint *)&this->field_0x10;
  if ((uVar1 & 0x18) == 0) {
    pvVar7 = __dynamic_cast(param_1,(__class_type_info *)&_ZTIN10__cxxabiv116__shim_type_infoE,
                            (__class_type_info *)&_ZTIN10__cxxabiv117__pbase_type_infoE,0);
    if (pvVar7 == (void *)0x0) goto LAB_140003ca8;
    if ((*(byte *)((longlong)pvVar7 + 0x10) & 0x18) != 0) goto LAB_140003c40;
    _Str1 = *(char **)&this->field_0x8;
    if (_Str1 == pcVar2) goto LAB_140003c55;
  }
  else {
LAB_140003c40:
    if (this == (__pointer_type_info *)param_1) goto LAB_140003c55;
    _Str1 = *(char **)&this->field_0x8;
  }
  iVar6 = strcmp(_Str1,pcVar2);
  if (iVar6 != 0) {
LAB_140003ca8:
    pvVar7 = __dynamic_cast(param_1,(__class_type_info *)&_ZTIN10__cxxabiv116__shim_type_infoE,
                            (__class_type_info *)&_ZTIN10__cxxabiv119__pointer_type_infoE,0);
    if (pvVar7 != (void *)0x0) {
      if (*param_2 == (longlong *)0x0) {
        pvVar8 = (void *)0x0;
      }
      else {
        pvVar8 = *(void **)*param_2;
        *param_2 = pvVar8;
      }
      if (((~uVar1 & *(uint *)((longlong)pvVar7 + 0x10) & 7) == 0) &&
         ((~*(uint *)((longlong)pvVar7 + 0x10) & uVar1 & 0x60) == 0)) {
        pvVar3 = *(void **)&this->field_0x18;
        p_Var4 = *(__shim_type_info **)((longlong)pvVar7 + 0x18);
        pcVar2 = *(char **)((longlong)pvVar3 + 8);
        if (pcVar2 == *(char **)&p_Var4->field_0x8) {
          return true;
        }
        iVar6 = strcmp(pcVar2,*(char **)&p_Var4->field_0x8);
        if (iVar6 == 0) {
          return true;
        }
        if ((pcVar2 == "v") || ((*pcVar2 == 'v' && (pcVar2[1] == '\0')))) {
          pvVar7 = __dynamic_cast(p_Var4,(__class_type_info *)&_ZTIN10__cxxabiv116__shim_type_infoE,
                                  (__class_type_info *)&_ZTIN10__cxxabiv120__function_type_infoE,0);
          return pvVar7 == (void *)0x0;
        }
        this_00 = __dynamic_cast(pvVar3,(__class_type_info *)&_ZTIN10__cxxabiv116__shim_type_infoE,
                                 (__class_type_info *)&_ZTIN10__cxxabiv119__pointer_type_infoE,0);
        if (this_00 == (__pointer_type_info *)0x0) {
          this_01 = __dynamic_cast(pvVar3,(__class_type_info *)&_ZTIN10__cxxabiv116__shim_type_infoE
                                   ,(__class_type_info *)
                                    &_ZTIN10__cxxabiv129__pointer_to_member_type_infoE,0);
          if (this_01 == (__pointer_to_member_type_info *)0x0) {
            local_80 = __dynamic_cast(pvVar3,(__class_type_info *)
                                             &_ZTIN10__cxxabiv116__shim_type_infoE,
                                      (__class_type_info *)&_ZTIN10__cxxabiv117__class_type_infoE,0)
            ;
            if ((local_80 != (void *)0x0) &&
               (local_90 = __dynamic_cast(p_Var4,(__class_type_info *)
                                                 &_ZTIN10__cxxabiv116__shim_type_infoE,
                                          (__class_type_info *)
                                          &_ZTIN10__cxxabiv117__class_type_infoE,0),
               local_90 != (longlong *)0x0)) {
              local_41 = pvVar8 != (void *)0x0;
              local_88 = 0;
              local_78 = 0xffffffffffffffff;
              uStack_50 = 0;
              local_70 = (void *)0x0;
              uStack_68 = 0;
              local_60 = 0;
              uStack_58 = 0;
              local_51 = 0;
              local_40 = 0;
              uStack_49 = 0x100;
              (**(code **)(*local_90 + 0x38))(local_90,&local_90,pvVar8,1);
              if ((int)local_60 != 1) {
                return false;
              }
              pvVar7 = (void *)0x0;
              if (pvVar8 != (void *)0x0) {
                pvVar7 = local_70;
              }
              *param_2 = pvVar7;
              return true;
            }
          }
          else if ((uVar1 & 1) != 0) {
            bVar5 = __pointer_to_member_type_info::can_catch_nested(this_01,p_Var4);
            return bVar5;
          }
        }
        else if ((uVar1 & 1) != 0) {
          bVar5 = can_catch_nested(this_00,p_Var4);
          return bVar5;
        }
      }
    }
    return false;
  }
LAB_140003c55:
  if (*param_2 != (undefined8 *)0x0) {
    *param_2 = *(void **)*param_2;
  }
  return true;
}

