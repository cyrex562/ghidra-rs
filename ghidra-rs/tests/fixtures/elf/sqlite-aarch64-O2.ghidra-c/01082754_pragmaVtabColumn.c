
undefined8 pragmaVtabColumn(long *param_1,long *param_2,uint param_3)

{
  ushort uVar1;
  ushort uVar2;
  undefined4 uVar3;
  long lVar4;
  undefined8 uVar5;
  long *plVar6;
  undefined8 *puVar7;
  undefined8 *puVar8;
  undefined8 uVar9;
  
  if ((int)(uint)*(byte *)(*param_1 + 0x29) <= (int)param_3) {
    setResultStrOrError(param_2,param_1[(ulong)(param_3 - *(byte *)(*param_1 + 0x29)) + 3],
                        0xffffffff,1,0xffffffffffffffff);
    return 0;
  }
  plVar6 = (long *)param_1[1];
  if (plVar6 != (long *)0x0) {
    if ((plVar6[0x15] != 0) && (param_3 < *(ushort *)(plVar6 + 0x19))) {
      puVar8 = (undefined8 *)(plVar6[0x15] + (ulong)param_3 * 0x38);
      uVar1 = *(ushort *)(puVar8 + 1);
      goto joined_r0x010827f0;
    }
    lVar4 = *plVar6;
    *(undefined4 *)(lVar4 + 0x50) = 0x19;
    sqlite3ErrorFinish(lVar4,0x19);
  }
  puVar8 = &columnNullValue_nullMem;
  uVar1 = DAT_010085c8;
joined_r0x010827f0:
  if ((uVar1 >> 0xb & 1) != 0) {
    *(ushort *)(puVar8 + 1) = uVar1 & 0xe7ff | 0x1000;
  }
  if (plVar6 != (long *)0x0) {
    if (((int)plVar6[7] == 0) && (*(char *)(*plVar6 + 99) == '\0')) {
      uVar3 = 0;
    }
    else {
      uVar3 = apiHandleError(*plVar6,(int)plVar6[7]);
    }
    *(undefined4 *)(plVar6 + 7) = uVar3;
  }
  puVar7 = (undefined8 *)*param_2;
  if ((*(ushort *)(puVar7 + 1) & 0x2400) != 0) {
    vdbeMemClearExternAndSetNull(puVar7);
  }
  uVar9 = *puVar8;
  uVar5 = puVar8[2];
  puVar7[1] = puVar8[1];
  *puVar7 = uVar9;
  uVar2 = *(ushort *)(puVar7 + 1);
  puVar7[2] = uVar5;
  uVar1 = uVar2 & 0xfbff;
  *(ushort *)(puVar7 + 1) = uVar1;
  if (((uVar2 & 0x12) != 0) && ((*(ushort *)(puVar8 + 1) >> 0xb & 1) == 0)) {
    *(ushort *)(puVar7 + 1) = uVar1 | 0x1000;
    sqlite3VdbeMemMakeWriteable(puVar7);
  }
  return 0;
}

