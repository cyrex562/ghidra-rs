
void unicodeFunc(long *param_1,undefined8 param_2,long *param_3)

{
  byte bVar1;
  long lVar2;
  byte *pbVar3;
  uint uVar4;
  ulong uVar5;
  uint uVar6;
  
  lVar2 = *param_3;
  if (lVar2 != 0) {
    if ((((*(ushort *)(lVar2 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar2 + 10) == '\x01')) {
      pbVar3 = *(byte **)(lVar2 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar2 + 8) & 1) != 0) {
        return;
      }
      pbVar3 = (byte *)valueToText(lVar2,1);
    }
    if (pbVar3 != (byte *)0x0) {
      bVar1 = *pbVar3;
      uVar5 = (ulong)bVar1;
      if (bVar1 != 0) {
        if (0xbf < bVar1) {
          uVar6 = (uint)(char)pbVar3[1];
          uVar4 = (uint)(byte)sqlite3_db_config_aFlagOp[uVar5 + 0x60];
          if ((char)pbVar3[1] < -0x40) {
            pbVar3 = pbVar3 + 2;
            do {
              uVar4 = uVar6 & 0x3f | uVar4 << 6;
              uVar6 = (uint)(char)*pbVar3;
              pbVar3 = pbVar3 + 1;
            } while ((int)uVar6 < -0x40);
          }
          uVar6 = 0xfffd;
          if ((0x7f < uVar4 && uVar4 >> 1 != 0x7fff) && uVar4 >> 0xb != 0x1b) {
            uVar6 = uVar4;
          }
          uVar5 = (ulong)uVar6;
        }
        param_1 = (long *)*param_1;
        if ((*(ushort *)(param_1 + 1) & 0x2400) != 0) {
          vdbeReleaseAndSetInt64();
          return;
        }
        *param_1 = (long)(int)uVar5;
        *(undefined2 *)(param_1 + 1) = 4;
      }
    }
  }
  return;
}

