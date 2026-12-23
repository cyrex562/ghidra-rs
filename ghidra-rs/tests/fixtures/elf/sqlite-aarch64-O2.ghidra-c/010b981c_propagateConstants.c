
void propagateConstants(long *param_1,long param_2)

{
  undefined8 *puVar1;
  int iVar2;
  long lVar3;
  undefined8 uVar4;
  long *local_b8;
  code *pcStack_b0;
  code *local_a8;
  undefined8 uStack_a0;
  undefined8 local_98;
  long **pplStack_90;
  long *local_88;
  long lStack_80;
  undefined8 local_78;
  undefined4 local_70;
  undefined8 *local_68;
  
  lStack_80 = *param_1 + 99;
  local_88 = param_1;
  do {
    while( true ) {
      local_78 = 0;
      local_68 = (undefined8 *)0x0;
      local_70 = 0;
      findConstInWhere(&local_88,*(undefined8 *)(param_2 + 0x30));
      if ((int)local_78 != 0) break;
      if (local_78._4_4_ == 0) {
        return;
      }
    }
    pcStack_b0 = propagateConstantExprRewrite;
    local_a8 = sqlite3SelectWalkNoop;
    uStack_a0 = 0;
    local_98 = 0;
    local_b8 = param_1;
    pplStack_90 = &local_88;
    if (*(long *)(param_2 + 0x30) != 0) {
      walkExpr(&local_b8);
    }
    puVar1 = local_68;
    if (local_68 != (undefined8 *)0x0) {
      lVar3 = *local_88;
      if (lVar3 == 0) {
LAB_010b990c:
        if (sqlite3Config != 0) {
          iVar2 = (*DAT_01118580)(local_68);
          sqlite3Stat = sqlite3Stat - iVar2;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar1);
      }
      else if (*(long *)(lVar3 + 0x2f8) == 0) {
        if (*(undefined8 **)(lVar3 + 0x1e8) <= local_68) goto LAB_010b990c;
        if (local_68 < *(undefined8 **)(lVar3 + 0x1d8)) {
          if (local_68 < *(undefined8 **)(lVar3 + 0x1e0)) goto LAB_010b990c;
          uVar4 = *(undefined8 *)(lVar3 + 0x1c0);
          *(undefined8 **)(lVar3 + 0x1c0) = local_68;
          *local_68 = uVar4;
        }
        else {
          uVar4 = *(undefined8 *)(lVar3 + 0x1d0);
          *(undefined8 **)(lVar3 + 0x1d0) = local_68;
          *local_68 = uVar4;
        }
      }
      else {
        measureAllocationSize(lVar3,local_68);
      }
    }
    if (local_78._4_4_ == 0) {
      return;
    }
  } while( true );
}

