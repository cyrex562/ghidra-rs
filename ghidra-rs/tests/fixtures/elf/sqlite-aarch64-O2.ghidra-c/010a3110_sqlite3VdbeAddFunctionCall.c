
void sqlite3VdbeAddFunctionCall
               (long *param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4,int param_5,
               undefined8 *param_6,int param_7)

{
  undefined4 uVar1;
  int iVar2;
  undefined8 *puVar3;
  undefined8 uVar4;
  undefined4 uVar5;
  long lVar6;
  
  lVar6 = param_1[2];
  puVar3 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,(long)(param_5 * 8 + 0x30));
  if (puVar3 == (undefined8 *)0x0) {
    if ((*(byte *)((long)param_6 + 4) >> 4 & 1) != 0) {
      lVar6 = *param_1;
      if (lVar6 != 0) {
        if (*(long *)(lVar6 + 0x2f8) != 0) {
          measureAllocationSize(lVar6,param_6);
          return;
        }
        if (param_6 < *(undefined8 **)(lVar6 + 0x1e8)) {
          if (*(undefined8 **)(lVar6 + 0x1d8) <= param_6) {
            uVar4 = *(undefined8 *)(lVar6 + 0x1d0);
            *(undefined8 **)(lVar6 + 0x1d0) = param_6;
            *param_6 = uVar4;
            return;
          }
          if (*(undefined8 **)(lVar6 + 0x1e0) <= param_6) {
            uVar4 = *(undefined8 *)(lVar6 + 0x1c0);
            *(undefined8 **)(lVar6 + 0x1c0) = param_6;
            *param_6 = uVar4;
            return;
          }
        }
      }
      if (sqlite3Config != 0) {
        iVar2 = (*DAT_01118580)(param_6);
        sqlite3Stat = sqlite3Stat - iVar2;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
                    /* WARNING: Could not recover jumptable at 0x010a3294. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (*DAT_01118570)(param_6);
      return;
    }
  }
  else {
    uVar1 = *(undefined4 *)(lVar6 + 0x98);
    *puVar3 = 0;
    puVar3[1] = param_6;
    uVar5 = 0x40;
    if (param_7 == 0) {
      uVar5 = 0x41;
    }
    puVar3[3] = 0;
    *(undefined4 *)(puVar3 + 4) = uVar1;
    *(undefined4 *)((long)puVar3 + 0x24) = 0;
    *(char *)((long)puVar3 + 0x29) = (char)param_5;
    sqlite3VdbeAddOp4(lVar6,uVar5,param_2,param_3,param_4,puVar3,0xfffffff0);
    if (0 < (int)*(uint *)(lVar6 + 0x98)) {
      *(ushort *)(*(long *)(lVar6 + 0x90) + (ulong)*(uint *)(lVar6 + 0x98) * 0x18 + -0x16) =
           (ushort)param_7 & 0x2e;
    }
  }
  return;
}

