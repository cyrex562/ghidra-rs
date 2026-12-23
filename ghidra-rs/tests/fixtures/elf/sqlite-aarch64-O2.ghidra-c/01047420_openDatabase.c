
ulong openDatabase(undefined8 param_1,undefined8 *param_2,uint param_3,undefined8 param_4)

{
  uint uVar1;
  int iVar2;
  u8 uVar3;
  bool bVar4;
  int iVar5;
  ulong uVar6;
  ____u8 dest;
  long lVar7;
  undefined8 uVar8;
  undefined8 *puVar9;
  undefined4 uVar10;
  char *pcVar11;
  long local_70;
  long local_68;
  uint local_44;
  
  local_70 = 0;
  local_68 = 0;
  *param_2 = 0;
  uVar6 = sqlite3_initialize();
  if ((int)uVar6 != 0) {
    return uVar6;
  }
  bVar4 = true;
  if (((param_3 >> 0xf & 1) == 0) && (DAT_0111854c != '\0')) {
    if ((param_3 >> 0x10 & 1) == 0) {
      bVar4 = DAT_0111854d == '\0';
      goto LAB_01047488;
    }
    bVar4 = false;
    if ((param_3 >> 0x12 & 1) == 0) goto LAB_0104748c;
LAB_010474ac:
    param_3 = param_3 & 0xfffdffff;
  }
  else {
LAB_01047488:
    if ((param_3 >> 0x12 & 1) != 0) goto LAB_010474ac;
LAB_0104748c:
    if (DAT_01118694 != 0) {
      param_3 = param_3 | 0x20000;
    }
  }
  local_44 = param_3 & 0xfff600e7;
  dest = (____u8)sqlite3Malloc(0x300);
  if (dest == (____u8)0x0) {
LAB_010477a4:
    uVar6 = 7;
  }
  else {
    fastMemset(dest,0,0x300);
    if (!bVar4) {
      dest[0x18] = 8;
      dest[0x19] = 0;
      dest[0x1a] = 0;
      dest[0x1b] = 0;
      dest[0x1c] = 0;
      dest[0x1d] = 0;
      dest[0x1e] = 0;
      dest[0x1f] = 0;
    }
    uVar10 = 0xff;
    if ((param_3 & 0x2000000) != 0) {
      uVar10 = 0xffffffff;
    }
    *(undefined4 *)(dest + 0x54) = uVar10;
    dest[0x28] = 2;
    dest[0x29] = 0;
    dest[0x2a] = 0;
    dest[0x2b] = 0;
    dest[0x6d] = 0x6d;
    dest[0xb0] = 0xe8;
    dest[0xb1] = 3;
    dest[0xb2] = 0;
    dest[0xb3] = 0;
    dest[0xb4] = 0;
    dest[0xb5] = 0;
    dest[0xb6] = 0;
    dest[0xb7] = 0;
    dest[0xa8] = 0x50;
    dest[0xa9] = 0xc3;
    dest[0xaa] = 0;
    dest[0xab] = 0;
    dest[0xac] = 0xfe;
    dest[0xad] = 0x7f;
    dest[0xae] = 0;
    dest[0xaf] = 0;
    dest[0x90] = 0xd0;
    dest[0x91] = 7;
    dest[0x92] = 0;
    dest[0x93] = 0;
    dest[0x94] = 0xe8;
    dest[0x95] = 3;
    dest[0x96] = 0;
    dest[0x97] = 0;
    dest[0x88] = 0;
    dest[0x89] = 0xca;
    dest[0x8a] = 0x9a;
    dest[0x8b] = 0x3b;
    dest[0x8c] = 0;
    dest[0x8d] = 0xca;
    dest[0x8e] = 0x9a;
    dest[0x8f] = 0x3b;
    *(____u8 *)(dest + 0x20) = dest + 0x290;
    dest[0xa0] = 0x7f;
    dest[0xa1] = 0;
    dest[0xa2] = 0;
    dest[0xa3] = 0;
    dest[0xa4] = 10;
    dest[0xa5] = 0;
    dest[0xa6] = 0;
    dest[0xa7] = 0;
    dest[0x98] = 0xf4;
    uVar8 = DAT_01118670;
    dest[0x99] = 1;
    dest[0x9a] = 0;
    dest[0x9b] = 0;
    dest[0x9c] = 0x80;
    dest[0x9d] = 0xb2;
    dest[0x9e] = 0xe6;
    dest[0x9f] = 0xe;
    dest[0x198] = 1;
    dest[0x199] = 0;
    dest[0x19a] = 0;
    dest[0x19b] = 0;
    dest[0x19c] = 0;
    dest[0x19d] = 0;
    *(undefined8 *)(dest + 0x40) = uVar8;
    *(undefined ***)(dest + 200) = &sqlite3StdType;
    dest[0xb4] = 0;
    dest[0xb5] = 0;
    dest[0xb6] = 0;
    dest[0xb7] = 0;
    dest[0x30] = 0xe0;
    dest[0x31] = 0x80;
    dest[0x32] = 4;
    dest[0x33] = 0xe0;
    dest[0x34] = 0;
    dest[0x35] = 0;
    dest[0x36] = 0;
    dest[0x37] = 0;
    dest[0x61] = 1;
    dest[0x66] = 0xff;
    dest[0x70] = 0;
    dest[0x71] = 0;
    dest[0x72] = 0;
    dest[0x73] = 0;
    dest[0x270] = 0;
    dest[0x271] = 0;
    dest[0x272] = 0;
    dest[0x273] = 0;
    dest[0x274] = 0;
    dest[0x275] = 0;
    dest[0x276] = 0;
    dest[0x277] = 0;
    dest[0x268] = 0;
    dest[0x269] = 0;
    dest[0x26a] = 0;
    dest[0x26b] = 0;
    dest[0x26c] = 0;
    dest[0x26d] = 0;
    dest[0x26e] = 0;
    dest[0x26f] = 0;
    dest[0x260] = 0;
    dest[0x261] = 0;
    dest[0x262] = 0;
    dest[0x263] = 0;
    dest[0x264] = 0;
    dest[0x265] = 0;
    dest[0x266] = 0;
    dest[0x267] = 0;
    dest[0x228] = 0;
    dest[0x229] = 0;
    dest[0x22a] = 0;
    dest[0x22b] = 0;
    dest[0x22c] = 0;
    dest[0x22d] = 0;
    dest[0x22e] = 0;
    dest[0x22f] = 0;
    dest[0x220] = 0;
    dest[0x221] = 0;
    dest[0x222] = 0;
    dest[0x223] = 0;
    dest[0x224] = 0;
    dest[0x225] = 0;
    dest[0x226] = 0;
    dest[0x227] = 0;
    dest[0x218] = 0;
    dest[0x219] = 0;
    dest[0x21a] = 0;
    dest[0x21b] = 0;
    dest[0x21c] = 0;
    dest[0x21d] = 0;
    dest[0x21e] = 0;
    dest[0x21f] = 0;
    createCollation(dest,"BINARY",1,0,binCollFunc,0);
    createCollation(dest,"BINARY",3,0,binCollFunc,0);
    createCollation(dest,"BINARY",2,0,binCollFunc,0);
    createCollation(dest,"NOCASE",1,0,nocaseCollatingFunc,0);
    createCollation(dest,"RTRIM",1,0,rtrimCollFunc,0);
    if (dest[99] == 0) {
      *(uint *)(dest + 0x4c) = param_3 & 0xfff600e7;
      if ((1 << (ulong)(param_3 & 7) & 0x46U) == 0) {
        iVar5 = 0x15;
        sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x297ba,&DAT_01004379);
      }
      else {
        iVar5 = sqlite3ParseUri(param_4,param_1,&local_44,dest,&local_68,&local_70);
        if (iVar5 == 0) {
          iVar5 = sqlite3BtreeOpen(*(undefined8 *)dest,local_68,dest,*(long *)(dest + 0x20) + 8,0,
                                   local_44 | 0x100);
          if (iVar5 == 0) {
            *(undefined8 *)((*(undefined8 **)(*(long *)(dest + 0x20) + 8))[1] + 8) =
                 **(undefined8 **)(*(long *)(dest + 0x20) + 8);
            lVar7 = sqlite3SchemaGet(dest);
            uVar3 = dest[99];
            *(long *)(*(long *)(dest + 0x20) + 0x18) = lVar7;
            if (uVar3 == 0) {
              sqlite3SetTextEncoding(dest,*(undefined1 *)(lVar7 + 0x71));
            }
            uVar8 = sqlite3SchemaGet(dest,0);
            puVar9 = *(undefined8 **)(dest + 0x20);
            *puVar9 = &DAT_01002ed9;
            *(undefined1 *)(puVar9 + 2) = 3;
            uVar3 = dest[99];
            puVar9[4] = &DAT_01002a07;
            puVar9[7] = uVar8;
            *(undefined1 *)(puVar9 + 6) = 1;
            dest[0x6d] = 0x76;
            if (uVar3 != 0) goto LAB_010477a4;
            dest[0x50] = 0;
            dest[0x51] = 0;
            dest[0x52] = 0;
            dest[0x53] = 0;
            if (*(long *)(dest + 0x188) != 0) {
              sqlite3ErrorFinish(dest,0);
            }
            sqlite3RegisterPerConnectionBuiltinFunctions(dest);
            iVar5 = sqlite3_errcode(dest);
            if ((iVar5 == 0) &&
               ((DAT_011186d8 == (code *)0x0 || (iVar5 = (*DAT_011186d8)(500), iVar5 == 0)))) {
              sqlite3AutoLoadExtensions(dest);
              iVar5 = sqlite3_errcode(dest);
              if (iVar5 != 0) goto LAB_01047780;
            }
            else {
              *(int *)(dest + 0x50) = iVar5;
              sqlite3ErrorFinish(dest,iVar5);
            }
            setupLookaside(dest,0,DAT_0111855c,DAT_01118560);
            *(code **)(dest + 0x160) = sqlite3WalDefaultHook;
            dest[0x168] = 0xe8;
            dest[0x169] = 3;
            dest[0x16a] = 0;
            dest[0x16b] = 0;
            dest[0x16c] = 0;
            dest[0x16d] = 0;
            dest[0x16e] = 0;
            dest[0x16f] = 0;
          }
          else {
            iVar2 = 7;
            if (iVar5 != 0xc0a) {
              iVar2 = iVar5;
            }
            *(int *)(dest + 0x50) = iVar2;
            sqlite3ErrorFinish(dest);
          }
          goto LAB_01047780;
        }
        if (iVar5 == 7) {
          if ((dest[99] == 0) && (dest[100] == 0)) {
            dest[99] = 1;
            if (0 < *(int *)(dest + 0xdc)) {
              dest[400] = 1;
              dest[0x191] = 0;
              dest[0x192] = 0;
              dest[0x193] = 0;
            }
            iVar5 = 7;
            dest[0x19c] = 0;
            dest[0x19d] = 0;
            *(int *)(dest + 0x198) = *(int *)(dest + 0x198) + 1;
            if (*(long *)(dest + 0x158) != 0) {
              *(undefined4 *)(*(long *)(dest + 0x158) + 0x18) = 7;
            }
          }
          else {
            iVar5 = 7;
          }
        }
      }
      lVar7 = local_70;
      pcVar11 = (char *)0x0;
      if (local_70 != 0) {
        pcVar11 = "%s";
      }
      sqlite3ErrorWithMsg(dest,iVar5,pcVar11,local_70);
      if (lVar7 != 0) {
        if (sqlite3Config != 0) {
          iVar5 = (*DAT_01118580)(lVar7);
          sqlite3Stat = sqlite3Stat - iVar5;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(lVar7);
      }
    }
LAB_01047780:
    uVar3 = dest[0x6d];
    if (((uVar3 != 0x6d) && (uVar3 != 0x76)) && (uVar3 != 0xba)) {
      sqlite3_log(0x15,"API call with %s database connection pointer","invalid");
      sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x294f3,&DAT_01004379);
      uVar6 = 0x15;
LAB_01047828:
      dest[0x6d] = 0xba;
      goto LAB_01047830;
    }
    if (dest[99] != 0) goto LAB_010477a4;
    uVar1 = *(uint *)(dest + 0x54) & *(uint *)(dest + 0x50);
    uVar6 = (ulong)uVar1;
    if ((uVar1 & 0xff) != 7) {
      if (uVar1 == 0) goto LAB_01047830;
      goto LAB_01047828;
    }
  }
  sqlite3Close(dest,0);
  dest = (____u8)0x0;
LAB_01047830:
  *param_2 = dest;
  if (local_68 != 0) {
    for (pcVar11 = (char *)(local_68 + -4);
        ((pcVar11[3] != '\0' || (pcVar11[2] != '\0')) ||
        ((pcVar11[1] != '\0' || (*pcVar11 != '\0')))); pcVar11 = pcVar11 + -1) {
    }
    if (sqlite3Config != 0) {
      iVar5 = (*DAT_01118580)(pcVar11);
      sqlite3Stat = sqlite3Stat - iVar5;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(pcVar11);
  }
  return uVar6;
}

