
void charFunc(undefined8 *param_1,int param_2,undefined8 *param_3)

{
  undefined8 *puVar1;
  byte bVar2;
  int iVar3;
  byte *pbVar4;
  ulong uVar5;
  byte bVar6;
  byte bVar7;
  byte *pbVar8;
  byte *pbVar9;
  
  iVar3 = sqlite3_initialize();
  if (iVar3 == 0) {
    uVar5 = 0;
    pbVar4 = (byte *)sqlite3Malloc((long)(param_2 * 4 + 1));
    if (pbVar4 != (byte *)0x0) {
      if (0 < param_2) {
        puVar1 = param_3 + param_2;
        pbVar8 = pbVar4;
        do {
          while( true ) {
            uVar5 = sqlite3VdbeIntValue(*param_3);
            if (uVar5 < 0x110000) break;
            bVar6 = 0xbd;
            bVar7 = 0xbf;
            bVar2 = 0xef;
LAB_0044eee8:
            param_3 = param_3 + 1;
            *pbVar8 = bVar2;
            pbVar9 = pbVar8 + 3;
            pbVar8[1] = bVar7;
            pbVar8[2] = bVar6;
            pbVar8 = pbVar9;
            if (param_3 == puVar1) goto LAB_0044ef00;
          }
          if ((uVar5 & 0x1fff80) == 0) {
            *pbVar8 = (byte)uVar5;
            pbVar9 = pbVar8 + 1;
          }
          else {
            bVar7 = (byte)(uVar5 >> 6);
            bVar6 = ((byte)uVar5 & 0x3f) + 0x80;
            if ((uVar5 & 0x1ff800) == 0) {
              pbVar8[1] = bVar6;
              pbVar9 = pbVar8 + 2;
              *pbVar8 = bVar7 - 0x40;
            }
            else {
              bVar2 = (byte)(uVar5 >> 0xc);
              bVar7 = (bVar7 & 0x3f) + 0x80;
              if ((uVar5 & 0x1f0000) == 0) {
                bVar2 = bVar2 - 0x20;
                goto LAB_0044eee8;
              }
              pbVar8[2] = bVar7;
              pbVar9 = pbVar8 + 4;
              pbVar8[3] = bVar6;
              *pbVar8 = (char)((uint)uVar5 >> 0x12) - 0x10;
              pbVar8[1] = (bVar2 & 0x3f) + 0x80;
            }
          }
          param_3 = param_3 + 1;
          pbVar8 = pbVar9;
        } while (param_3 != puVar1);
LAB_0044ef00:
        uVar5 = (long)pbVar9 - (long)pbVar4;
        if (0x7fffffff < uVar5) {
          sqlite3_free(pbVar4);
          *(undefined4 *)((long)param_1 + 0x24) = 0x12;
          sqlite3VdbeMemSetStr(*param_1,"string or blob too big",0xffffffffffffffff,1,0);
          return;
        }
      }
      setResultStrOrError(param_1,pbVar4,uVar5 & 0xffffffff,1,sqlite3_free);
      return;
    }
  }
  sqlite3_result_error_nomem(param_1);
  return;
}

