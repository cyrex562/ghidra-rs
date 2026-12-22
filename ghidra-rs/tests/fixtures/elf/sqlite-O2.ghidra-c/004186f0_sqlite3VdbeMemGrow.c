
undefined8 sqlite3VdbeMemGrow(long param_1,int param_2,int param_3)

{
  ushort uVar1;
  long lVar2;
  long lVar3;
  uint uVar4;
  ulong uVar5;
  long lVar6;
  
  lVar6 = (long)param_2;
  if (*(int *)(param_1 + 0x20) < 1) {
LAB_0041872e:
    if (*(long *)(param_1 + 0x28) == 0) {
      uVar5 = sqlite3Malloc(lVar6);
    }
    else {
      uVar5 = sqlite3DbMallocRawNN(*(long *)(param_1 + 0x28),lVar6);
    }
    *(ulong *)(param_1 + 0x18) = uVar5;
LAB_0041874a:
    if (uVar5 == 0) {
LAB_00418840:
      if ((*(byte *)(param_1 + 9) & 0x24) == 0) {
        *(undefined2 *)(param_1 + 8) = 1;
      }
      else {
        vdbeMemClearExternAndSetNull(param_1);
      }
      *(undefined8 *)(param_1 + 0x10) = 0;
      *(undefined4 *)(param_1 + 0x20) = 0;
      return 7;
    }
  }
  else {
    lVar2 = *(long *)(param_1 + 0x28);
    if ((param_3 == 0) || (lVar3 = *(long *)(param_1 + 0x10), lVar3 != *(long *)(param_1 + 0x18))) {
      sqlite3DbFreeNN(lVar2);
      goto LAB_0041872e;
    }
    if (lVar2 != 0) {
      uVar5 = sqlite3DbRealloc(lVar2,lVar3);
      if ((uVar5 == 0) && (lVar3 != 0)) {
        sqlite3DbFreeNN(lVar2,lVar3);
        *(undefined8 *)(param_1 + 0x10) = 0;
        *(undefined8 *)(param_1 + 0x18) = 0;
        goto LAB_00418840;
      }
      *(ulong *)(param_1 + 0x10) = uVar5;
      *(ulong *)(param_1 + 0x18) = uVar5;
      param_3 = 0;
      goto LAB_0041874a;
    }
    uVar5 = sqlite3Realloc(lVar3,lVar6);
    *(ulong *)(param_1 + 0x18) = uVar5;
    if (uVar5 == 0) {
      param_3 = 0;
      sqlite3_free(*(undefined8 *)(param_1 + 0x10));
      uVar5 = *(ulong *)(param_1 + 0x18);
      *(ulong *)(param_1 + 0x10) = uVar5;
      goto LAB_0041874a;
    }
    *(ulong *)(param_1 + 0x10) = uVar5;
    param_3 = 0;
  }
  lVar6 = *(long *)(param_1 + 0x28);
  if ((lVar6 != 0) && (uVar5 < *(ulong *)(lVar6 + 0x1e8))) {
    uVar4 = 0x80;
    if (*(ulong *)(lVar6 + 0x1d8) <= uVar5) goto LAB_00418786;
    if (*(ulong *)(lVar6 + 0x1e0) <= uVar5) {
      uVar4 = (uint)*(ushort *)(lVar6 + 0x19e);
      goto LAB_00418786;
    }
  }
  uVar4 = (*DAT_004d9198)();
LAB_00418786:
  *(uint *)(param_1 + 0x20) = uVar4;
  if ((param_3 != 0) && (*(void **)(param_1 + 0x10) != (void *)0x0)) {
    memcpy(*(void **)(param_1 + 0x18),*(void **)(param_1 + 0x10),(long)*(int *)(param_1 + 0xc));
  }
  uVar1 = *(ushort *)(param_1 + 8);
  if ((uVar1 & 0x400) != 0) {
    (**(code **)(param_1 + 0x30))(*(undefined8 *)(param_1 + 0x10));
    uVar1 = *(ushort *)(param_1 + 8);
  }
  *(ushort *)(param_1 + 8) = uVar1 & 0xe3ff;
  *(undefined8 *)(param_1 + 0x10) = *(undefined8 *)(param_1 + 0x18);
  return 0;
}

