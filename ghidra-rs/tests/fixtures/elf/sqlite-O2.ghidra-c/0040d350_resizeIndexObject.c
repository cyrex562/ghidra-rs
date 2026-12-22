
undefined8 resizeIndexObject(undefined8 param_1,long param_2,int param_3)

{
  long lVar1;
  void *pvVar2;
  undefined8 uVar3;
  
  if (param_3 <= (int)(uint)*(ushort *)(param_2 + 0x60)) {
    return 0;
  }
  pvVar2 = (void *)sqlite3DbMallocZero(param_1,(long)(param_3 * 0xd));
  if (pvVar2 == (void *)0x0) {
    uVar3 = 7;
  }
  else {
    pvVar2 = memcpy(pvVar2,*(void **)(param_2 + 0x40),(ulong)*(ushort *)(param_2 + 0x60) << 3);
    *(void **)(param_2 + 0x40) = pvVar2;
    pvVar2 = memcpy((void *)((long)pvVar2 + (long)param_3 * 8),*(void **)(param_2 + 0x10),
                    (ulong)*(ushort *)(param_2 + 0x5e) * 2 + 2);
    *(void **)(param_2 + 0x10) = pvVar2;
    lVar1 = (long)param_3 * 2;
    pvVar2 = memcpy((void *)((long)pvVar2 + lVar1),*(void **)(param_2 + 8),
                    (ulong)*(ushort *)(param_2 + 0x60) * 2);
    *(void **)(param_2 + 8) = pvVar2;
    pvVar2 = memcpy((void *)((long)pvVar2 + lVar1),*(void **)(param_2 + 0x38),
                    (ulong)*(ushort *)(param_2 + 0x60));
    *(byte *)(param_2 + 99) = *(byte *)(param_2 + 99) | 0x10;
    *(short *)(param_2 + 0x60) = (short)param_3;
    *(void **)(param_2 + 0x38) = pvVar2;
    uVar3 = 0;
  }
  return uVar3;
}

