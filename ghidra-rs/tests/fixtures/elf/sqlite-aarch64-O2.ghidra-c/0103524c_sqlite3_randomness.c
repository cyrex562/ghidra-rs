
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void sqlite3_randomness(int param_1,undefined1 *param_2)

{
  undefined1 uVar1;
  char cVar2;
  int iVar3;
  long lVar4;
  byte bVar5;
  int local_140 [64];
  
  iVar3 = sqlite3_initialize();
  if (iVar3 == 0) {
    if ((param_1 < 1) || (param_2 == (undefined1 *)0x0)) {
      sqlite3Prng = '\0';
    }
    else {
      if (sqlite3Prng == '\0') {
        iVar3 = sqlite3_initialize();
        if ((iVar3 == 0) && (DAT_0111a5a1 = 0, vfsList != 0)) {
          if (DAT_011186ec == 0) {
            (**(code **)(vfsList + 0x68))(vfsList,0x100,local_140);
          }
          else {
            local_140[0] = DAT_011186ec;
            local_140[0x3e] = 0;
            local_140[0x3f] = 0;
            local_140[0x3d] = 0;
            local_140[0x3b] = 0;
            local_140[0x3c] = 0;
            local_140[0x39] = 0;
            local_140[0x3a] = 0;
            local_140[0x37] = 0;
            local_140[0x38] = 0;
            local_140[0x35] = 0;
            local_140[0x36] = 0;
            local_140[0x33] = 0;
            local_140[0x34] = 0;
            local_140[0x31] = 0;
            local_140[0x32] = 0;
            local_140[0x2f] = 0;
            local_140[0x30] = 0;
            local_140[0x2d] = 0;
            local_140[0x2e] = 0;
            local_140[0x2b] = 0;
            local_140[0x2c] = 0;
            local_140[0x29] = 0;
            local_140[0x2a] = 0;
            local_140[0x27] = 0;
            local_140[0x28] = 0;
            local_140[0x25] = 0;
            local_140[0x26] = 0;
            local_140[0x23] = 0;
            local_140[0x24] = 0;
            local_140[0x21] = 0;
            local_140[0x22] = 0;
            local_140[0x1f] = 0;
            local_140[0x20] = 0;
            local_140[0x1d] = 0;
            local_140[0x1e] = 0;
            local_140[0x1b] = 0;
            local_140[0x1c] = 0;
            local_140[0x19] = 0;
            local_140[0x1a] = 0;
            local_140[0x17] = 0;
            local_140[0x18] = 0;
            local_140[0x15] = 0;
            local_140[0x16] = 0;
            local_140[0x13] = 0;
            local_140[0x14] = 0;
            local_140[0x11] = 0;
            local_140[0x12] = 0;
            local_140[0xf] = 0;
            local_140[0x10] = 0;
            local_140[0xd] = 0;
            local_140[0xe] = 0;
            local_140[0xb] = 0;
            local_140[0xc] = 0;
            local_140[9] = 0;
            local_140[10] = 0;
            local_140[7] = 0;
            local_140[8] = 0;
            local_140[5] = 0;
            local_140[6] = 0;
            local_140[3] = 0;
            local_140[4] = 0;
            local_140[1] = 0;
            local_140[2] = 0;
          }
        }
        else {
          DAT_0111a5a1 = 0;
          local_140[2] = 0;
          local_140[3] = 0;
          local_140[0] = 0;
          local_140[1] = 0;
          local_140[6] = 0;
          local_140[7] = 0;
          local_140[4] = 0;
          local_140[5] = 0;
          local_140[10] = 0;
          local_140[0xb] = 0;
          local_140[8] = 0;
          local_140[9] = 0;
          local_140[0xe] = 0;
          local_140[0xf] = 0;
          local_140[0xc] = 0;
          local_140[0xd] = 0;
          local_140[0x12] = 0;
          local_140[0x13] = 0;
          local_140[0x10] = 0;
          local_140[0x11] = 0;
          local_140[0x16] = 0;
          local_140[0x17] = 0;
          local_140[0x14] = 0;
          local_140[0x15] = 0;
          local_140[0x1a] = 0;
          local_140[0x1b] = 0;
          local_140[0x18] = 0;
          local_140[0x19] = 0;
          local_140[0x1e] = 0;
          local_140[0x1f] = 0;
          local_140[0x1c] = 0;
          local_140[0x1d] = 0;
          local_140[0x22] = 0;
          local_140[0x23] = 0;
          local_140[0x20] = 0;
          local_140[0x21] = 0;
          local_140[0x26] = 0;
          local_140[0x27] = 0;
          local_140[0x24] = 0;
          local_140[0x25] = 0;
          local_140[0x2a] = 0;
          local_140[0x2b] = 0;
          local_140[0x28] = 0;
          local_140[0x29] = 0;
          local_140[0x2e] = 0;
          local_140[0x2f] = 0;
          local_140[0x2c] = 0;
          local_140[0x2d] = 0;
          local_140[0x32] = 0;
          local_140[0x33] = 0;
          local_140[0x30] = 0;
          local_140[0x31] = 0;
          local_140[0x36] = 0;
          local_140[0x37] = 0;
          local_140[0x34] = 0;
          local_140[0x35] = 0;
          local_140[0x3a] = 0;
          local_140[0x3b] = 0;
          local_140[0x38] = 0;
          local_140[0x39] = 0;
          local_140[0x3e] = 0;
          local_140[0x3f] = 0;
          local_140[0x3c] = 0;
          local_140[0x3d] = 0;
        }
        lVar4 = 0;
        uRam000000000111a5ab = 0xf0e0d0c0b0a0908;
        _DAT_0111a5a3 = 0x706050403020100;
        uRam000000000111a5bb = 0x1f1e1d1c1b1a1918;
        _DAT_0111a5b3 = 0x1716151413121110;
        uRam000000000111a5cb = 0x2f2e2d2c2b2a2928;
        _DAT_0111a5c3 = 0x2726252423222120;
        uRam000000000111a5db._0_1_ = '8';
        uRam000000000111a5db._1_1_ = '9';
        uRam000000000111a5db._2_1_ = ':';
        uRam000000000111a5db._3_1_ = ';';
        uRam000000000111a5db._4_1_ = '<';
        uRam000000000111a5db._5_1_ = '=';
        uRam000000000111a5db._6_1_ = '>';
        uRam000000000111a5db._7_1_ = '?';
        DAT_0111a5d3 = '0';
        DAT_0111a5d3_1._0_1_ = '1';
        DAT_0111a5d3_1._1_1_ = '2';
        DAT_0111a5d3_1._2_1_ = '3';
        DAT_0111a5d3_1._3_1_ = '4';
        DAT_0111a5d3_1._4_1_ = '5';
        DAT_0111a5d3_1._5_1_ = '6';
        DAT_0111a5d3_1._6_1_ = '7';
        uRam000000000111a5eb = 0x4f4e4d4c4b4a4948;
        _DAT_0111a5e3 = 0x4746454443424140;
        uRam000000000111a5fb = 0x5f5e5d5c5b5a5958;
        _DAT_0111a5f3 = 0x5756555453525150;
        uRam000000000111a60b._0_1_ = 'h';
        uRam000000000111a60b._1_1_ = 'i';
        uRam000000000111a60b._2_1_ = 'j';
        uRam000000000111a60b._3_1_ = 'k';
        uRam000000000111a60b._4_1_ = 'l';
        uRam000000000111a60b._5_1_ = 'm';
        uRam000000000111a60b._6_1_ = 'n';
        uRam000000000111a60b._7_1_ = 'o';
        DAT_0111a603 = '`';
        DAT_0111a603_1._0_1_ = 'a';
        DAT_0111a603_1._1_1_ = 'b';
        DAT_0111a603_1._2_1_ = 'c';
        DAT_0111a603_1._3_1_ = 'd';
        DAT_0111a603_1._4_1_ = 'e';
        DAT_0111a603_1._5_1_ = 'f';
        DAT_0111a603_1._6_1_ = 'g';
        uRam000000000111a61b = 0x7f7e7d7c7b7a7978;
        _DAT_0111a613 = 0x7776757473727170;
        uRam000000000111a62b = 0x8f8e8d8c8b8a8988;
        _DAT_0111a623 = 0x8786858483828180;
        uRam000000000111a63b = 0x9f9e9d9c9b9a9998;
        _DAT_0111a633 = 0x9796959493929190;
        uRam000000000111a64b = 0xafaeadacabaaa9a8;
        _DAT_0111a643 = 0xa7a6a5a4a3a2a1a0;
        uRam000000000111a65b = 0xbfbebdbcbbbab9b8;
        _DAT_0111a653 = 0xb7b6b5b4b3b2b1b0;
        uRam000000000111a66b = 0xcfcecdcccbcac9c8;
        _DAT_0111a663 = 0xc7c6c5c4c3c2c1c0;
        uRam000000000111a67b = 0xdfdedddcdbdad9d8;
        _DAT_0111a673 = 0xd7d6d5d4d3d2d1d0;
        uRam000000000111a68b = 0xefeeedecebeae9e8;
        _DAT_0111a683 = 0xe7e6e5e4e3e2e1e0;
        uRam000000000111a69b = 0xfffefdfcfbfaf9f8;
        _DAT_0111a693 = 0xf7f6f5f4f3f2f1f0;
        bVar5 = DAT_0111a5a1._1_1_;
        do {
          bVar5 = *(char *)((long)local_140 + lVar4) + (&DAT_0111a5a3)[lVar4] + bVar5;
          uVar1 = (&DAT_0111a5a3)[bVar5];
          (&DAT_0111a5a3)[bVar5] = (&DAT_0111a5a3)[lVar4];
          (&DAT_0111a5a3)[lVar4] = uVar1;
          lVar4 = lVar4 + 1;
        } while (lVar4 != 0x100);
        sqlite3Prng = '\x01';
      }
      else {
        bVar5 = DAT_0111a5a1._1_1_;
      }
      do {
        DAT_0111a5a1._0_1_ = (byte)DAT_0111a5a1 + 1;
        param_1 = param_1 + -1;
        cVar2 = (&DAT_0111a5a3)[(byte)DAT_0111a5a1];
        bVar5 = bVar5 + cVar2;
        (&DAT_0111a5a3)[(byte)DAT_0111a5a1] = (&DAT_0111a5a3)[bVar5];
        (&DAT_0111a5a3)[bVar5] = cVar2;
        *param_2 = (&DAT_0111a5a3)[(byte)((&DAT_0111a5a3)[(byte)DAT_0111a5a1] + cVar2)];
        param_2 = param_2 + 1;
      } while (param_1 != 0);
      DAT_0111a5a1 = CONCAT11(bVar5,(byte)DAT_0111a5a1);
    }
  }
  return;
}

