
uint FUN_14002f760(undefined8 *param_1,undefined4 param_2,int param_3)

{
  longlong lVar1;
  byte *pbVar2;
  uint uVar3;
  int iVar4;
  undefined1 *puVar5;
  
  if (param_1 != (undefined8 *)0x0) {
    lVar1 = param_1[1];
    *(undefined8 *)(lVar1 + 8) = *param_1;
    for (pbVar2 = *(byte **)(lVar1 + 0x10); pbVar2 != (byte *)0x0;
        pbVar2 = *(byte **)(pbVar2 + 0x28)) {
      if ((param_3 == 0) || ((pbVar2[1] & 1) != 0)) {
        lVar1 = *(longlong *)(pbVar2 + 0x18);
        if (lVar1 != 0) {
          if (DAT_14011ca28 != 0) {
            iVar4 = (*DAT_14011ca60)(lVar1);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(lVar1);
        }
        pbVar2[0x18] = 0;
        pbVar2[0x19] = 0;
        pbVar2[0x1a] = 0;
        pbVar2[0x1b] = 0;
        pbVar2[0x1c] = 0;
        pbVar2[0x1d] = 0;
        pbVar2[0x1e] = 0;
        pbVar2[0x1f] = 0;
        *pbVar2 = 4;
        *(undefined4 *)(pbVar2 + 4) = param_2;
      }
      else if ((*pbVar2 & 0xfd) == 0) {
        if ((pbVar2[1] & 0x40) != 0) {
          uVar3 = 0xb13;
LAB_14002f879:
          lVar1 = param_1[1];
          *(undefined8 *)(lVar1 + 8) = *param_1;
          for (puVar5 = *(undefined1 **)(lVar1 + 0x10); puVar5 != (undefined1 *)0x0;
              puVar5 = *(undefined1 **)(puVar5 + 0x28)) {
            lVar1 = *(longlong *)(puVar5 + 0x18);
            if (lVar1 != 0) {
              if (DAT_14011ca28 != 0) {
                iVar4 = (*DAT_14011ca60)(lVar1);
                DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
                DAT_14011e7e8 = DAT_14011e7e8 + -1;
              }
              (*DAT_14011ca50)(lVar1);
            }
            *(undefined8 *)(puVar5 + 0x18) = 0;
            *puVar5 = 4;
            *(uint *)(puVar5 + 4) = uVar3;
            FUN_14002d050((longlong)puVar5);
          }
          return uVar3;
        }
        if (*pbVar2 == 2) {
          *pbVar2 = 0;
        }
        else {
          pbVar2[4] = 0;
          pbVar2[5] = 0;
          pbVar2[6] = 0;
          pbVar2[7] = 0;
        }
        uVar3 = FUN_14002d140((longlong)pbVar2);
        if (uVar3 != 0) {
          pbVar2[1] = pbVar2[1] & 0xf1;
          goto LAB_14002f879;
        }
        FUN_14002d050((longlong)pbVar2);
        *pbVar2 = 3;
        pbVar2[1] = pbVar2[1] & 0xf1;
      }
      FUN_14002d050((longlong)pbVar2);
    }
  }
  return 0;
}

