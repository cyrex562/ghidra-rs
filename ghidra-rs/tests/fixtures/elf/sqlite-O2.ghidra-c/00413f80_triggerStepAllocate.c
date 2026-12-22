
undefined1 *
triggerStepAllocate(undefined8 *param_1,undefined1 param_2,undefined8 *param_3,undefined8 param_4,
                   undefined8 param_5)

{
  undefined1 *__dest;
  byte bVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined1 *puVar6;
  byte *pbVar7;
  undefined8 *puVar8;
  byte *pbVar9;
  
  uVar2 = *param_1;
  puVar6 = (undefined1 *)sqlite3DbMallocZero(uVar2,(ulong)*(uint *)(param_3 + 1) + 0x61);
  if (puVar6 != (undefined1 *)0x0) {
    __dest = puVar6 + 0x60;
    memcpy(__dest,(void *)*param_3,(ulong)*(uint *)(param_3 + 1));
    sqlite3Dequote(__dest);
    *(undefined1 **)(puVar6 + 0x18) = __dest;
    *puVar6 = param_2;
    pbVar7 = (byte *)sqlite3DbSpanDup(uVar2,param_4,param_5);
    if ((pbVar7 != (byte *)0x0) && (bVar1 = *pbVar7, bVar1 != 0)) {
      pbVar9 = pbVar7;
      do {
        if ((sqlite3CtypeMap[bVar1] & 1) != 0) {
          *pbVar9 = 0x20;
        }
        bVar1 = pbVar9[1];
        pbVar9 = pbVar9 + 1;
      } while (bVar1 != 0);
    }
    *(byte **)(puVar6 + 0x48) = pbVar7;
    if ((1 < *(byte *)((long)param_1 + 0x10c)) && (*(byte *)((long)param_1 + 0x10c) != 3)) {
      uVar2 = *(undefined8 *)(puVar6 + 0x18);
      puVar8 = (undefined8 *)sqlite3DbMallocZero(*param_1,0x20);
      if (puVar8 != (undefined8 *)0x0) {
        uVar4 = *param_3;
        uVar5 = param_3[1];
        uVar3 = param_1[0x31];
        *puVar8 = uVar2;
        puVar8[3] = uVar3;
        puVar8[1] = uVar4;
        puVar8[2] = uVar5;
        param_1[0x31] = puVar8;
      }
    }
  }
  return puVar6;
}

