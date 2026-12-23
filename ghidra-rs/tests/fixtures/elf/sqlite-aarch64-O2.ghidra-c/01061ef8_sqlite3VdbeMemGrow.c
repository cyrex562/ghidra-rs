
undefined8 sqlite3VdbeMemGrow(long param_1,int param_2,int param_3)

{
  bool bVar1;
  int iVar2;
  uint uVar3;
  long lVar4;
  ulong uVar5;
  ushort uVar6;
  undefined8 uVar7;
  undefined8 *puVar8;
  
  if ((param_3 == 0) || (*(int *)(param_1 + 0x20) < 1)) {
    if (*(int *)(param_1 + 0x20) < 1) goto LAB_01061ff0;
    puVar8 = *(undefined8 **)(param_1 + 0x18);
    lVar4 = *(long *)(param_1 + 0x28);
    if (lVar4 != 0) goto LAB_01061f50;
LAB_01061fa0:
    if (puVar8 != (undefined8 *)0x0) {
      if (sqlite3Config != 0) {
        iVar2 = (*DAT_01118580)(puVar8);
        sqlite3Stat = sqlite3Stat - iVar2;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar8);
    }
LAB_01061ff0:
    if (*(long *)(param_1 + 0x28) == 0) {
      uVar5 = sqlite3Malloc((long)param_2);
    }
    else {
      uVar5 = sqlite3DbMallocRawNN();
    }
    bVar1 = param_3 == 0;
    *(ulong *)(param_1 + 0x18) = uVar5;
  }
  else {
    puVar8 = *(undefined8 **)(param_1 + 0x18);
    if (*(undefined8 **)(param_1 + 0x10) != puVar8) {
      lVar4 = *(long *)(param_1 + 0x28);
      if (lVar4 == 0) goto LAB_01061fa0;
LAB_01061f50:
      if (*(long *)(lVar4 + 0x2f8) == 0) {
        if (*(undefined8 **)(lVar4 + 0x1e8) <= puVar8) goto LAB_01061fa0;
        if (puVar8 < *(undefined8 **)(lVar4 + 0x1d8)) {
          if (puVar8 < *(undefined8 **)(lVar4 + 0x1e0)) goto LAB_01061fa0;
          uVar7 = *(undefined8 *)(lVar4 + 0x1c0);
          *(undefined8 **)(lVar4 + 0x1c0) = puVar8;
          *puVar8 = uVar7;
        }
        else {
          uVar7 = *(undefined8 *)(lVar4 + 0x1d0);
          *(undefined8 **)(lVar4 + 0x1d0) = puVar8;
          *puVar8 = uVar7;
        }
      }
      else {
        measureAllocationSize(lVar4,puVar8);
      }
      goto LAB_01061ff0;
    }
    if (*(long *)(param_1 + 0x28) == 0) {
      uVar5 = sqlite3Realloc(*(undefined8 **)(param_1 + 0x10),(long)param_2);
      *(ulong *)(param_1 + 0x18) = uVar5;
      if (uVar5 == 0) {
        lVar4 = *(long *)(param_1 + 0x10);
        if (lVar4 == 0) {
          uVar5 = 0;
        }
        else {
          if (sqlite3Config != 0) {
            iVar2 = (*DAT_01118580)(lVar4);
            sqlite3Stat = sqlite3Stat - iVar2;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(lVar4);
          uVar5 = *(ulong *)(param_1 + 0x18);
        }
      }
    }
    else {
      uVar5 = sqlite3DbReallocOrFree();
      *(ulong *)(param_1 + 0x18) = uVar5;
    }
    *(ulong *)(param_1 + 0x10) = uVar5;
    bVar1 = true;
  }
  if (uVar5 == 0) {
    if ((*(ushort *)(param_1 + 8) & 0x2400) == 0) {
      *(undefined2 *)(param_1 + 8) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull(param_1);
    }
    *(undefined8 *)(param_1 + 0x10) = 0;
    *(undefined4 *)(param_1 + 0x20) = 0;
    return 7;
  }
  lVar4 = *(long *)(param_1 + 0x28);
  if ((lVar4 != 0) && (uVar5 < *(ulong *)(lVar4 + 0x1e8))) {
    if (*(ulong *)(lVar4 + 0x1d8) <= uVar5) {
      uVar3 = 0x80;
      goto LAB_01062054;
    }
    if (*(ulong *)(lVar4 + 0x1e0) <= uVar5) {
      uVar3 = (uint)*(ushort *)(lVar4 + 0x19e);
      goto LAB_01062054;
    }
  }
  uVar3 = (*DAT_01118580)();
LAB_01062054:
  *(uint *)(param_1 + 0x20) = uVar3;
  if ((!bVar1) && (*(____const_u8 *)(param_1 + 0x10) != (____const_u8)0x0)) {
    memcpyFast(*(____u8 *)(param_1 + 0x18),*(____const_u8 *)(param_1 + 0x10),
               (long)*(int *)(param_1 + 0xc));
  }
  uVar6 = *(ushort *)(param_1 + 8);
  if ((uVar6 >> 10 & 1) != 0) {
    (**(code **)(param_1 + 0x30))(*(undefined8 *)(param_1 + 0x10));
    uVar6 = *(ushort *)(param_1 + 8);
  }
  *(ushort *)(param_1 + 8) = uVar6 & 0xe3ff;
  *(undefined8 *)(param_1 + 0x10) = *(undefined8 *)(param_1 + 0x18);
  return 0;
}

