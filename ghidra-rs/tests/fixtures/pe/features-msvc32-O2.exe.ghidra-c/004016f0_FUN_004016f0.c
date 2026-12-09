
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

uint __cdecl FUN_004016f0(uint param_1,int param_2)

{
  char cVar1;
  uint uVar2;
  uint uVar3;
  undefined2 uVar4;
  int iVar5;
  uint uVar6;
  int iVar7;
  undefined4 *puVar8;
  char *pcVar9;
  int iVar10;
  undefined2 extraout_var;
  uint uVar11;
  char *pcVar12;
  float10 fVar13;
  float fVar14;
  double dVar15;
  double local_178;
  undefined8 local_170;
  undefined8 local_168;
  undefined8 local_160;
  uint local_158;
  undefined4 local_154;
  double local_150;
  undefined4 local_148;
  undefined1 local_144;
  undefined1 local_143;
  int local_140;
  uint local_13c;
  int iStack_138;
  uint uStack_134;
  int iStack_130;
  uint local_12c [12];
  double local_fc;
  undefined4 uStack_f4;
  undefined4 uStack_f0;
  undefined4 local_ec;
  undefined4 uStack_e8;
  undefined4 uStack_e4;
  undefined4 uStack_e0;
  int local_dc [4];
  double local_cc [3];
  undefined4 local_b4 [16];
  float local_74;
  int iStack_70;
  uint uStack_6c;
  int iStack_68;
  char local_64 [96];
  uint local_4;
  
  local_4 = DAT_00405040 ^ (uint)&local_178;
  fVar14 = (float)(int)param_1;
  local_140 = param_2;
  iStack_138 = (int)param_1 >> 0x1f;
  local_12c[4] = 0;
  local_12c[5] = 0x3ff00000;
  local_12c[6] = 0;
  local_12c[7] = 0x40000000;
  local_12c[8] = 0;
  local_12c[9] = 0x40080000;
  local_12c[10] = 0;
  local_12c[0xb] = 0x40100000;
  local_178 = 3.0517585400957614e-05;
  local_fc = (double)(int)param_1;
  local_13c = param_1;
  local_168 = (double)CONCAT44(fVar14,0x3fc00000);
  builtin_strncpy(local_64,"Mixed Case Words here",0x16);
  local_64[0x16] = '\0';
  local_64[0x17] = '\0';
  local_64[0x18] = '\0';
  local_64[0x19] = '\0';
  local_64[0x1a] = '\0';
  local_64[0x1b] = '\0';
  local_64[0x1c] = '\0';
  local_64[0x1d] = '\0';
  local_158 = param_1;
  local_154 = CONCAT22(7,(short)param_1);
  local_74 = 0.0;
  iStack_70 = 0x100;
  uStack_6c = 0xfffffffb;
  iStack_68 = -1;
  uStack_134 = 9;
  iStack_130 = 0;
  local_64[0x1e] = '\0';
  local_64[0x1f] = '\0';
  local_148 = 0x4030201;
  local_144 = 5;
  local_143 = (undefined1)param_1;
  local_dc[0] = 1;
  local_dc[1] = 2;
  local_dc[2] = 3;
  local_dc[3] = 4;
  local_12c[0] = param_1;
  local_12c[1] = 0;
  local_12c[2] = 1;
  local_12c[3] = 1;
  local_160 = (double)FUN_00402390(1.5,fVar14,2.0,0.5);
  local_170 = (double)FUN_00402400(1.5,fVar14,2.0);
  iVar5 = FUN_00402440(local_cc,1.0,2.0,(double)(int)local_158,0.5,-1.0,4.0);
  fVar13 = FUN_004024b0(1.0,2.0,(double)(int)local_158);
  local_168 = (double)fVar13 + *(double *)(iVar5 + 0x10);
  fVar13 = FUN_004023d0(1.5,fVar14,2.0,(float)((ulonglong)local_178 >> 0x20));
  uVar2 = local_158;
  local_150 = (double)CONCAT44(local_150._4_4_,(float)fVar13);
  local_168 = local_168 + (double)((float)fVar13 + local_160._4_4_ + (float)local_170) + 0.0;
  fVar13 = FUN_00401fe0(local_158,-0x1194d800,DAT_00405138 + 0xd5fa0e00,
                        ((int)DAT_00405138 >> 0x1f) + -2 + (uint)(0x2a05f1ff < DAT_00405138),2.5,
                        3.25);
  local_170 = local_168;
  local_168 = (double)(fVar13 + (float10)local_168);
  local_170 = (double)FUN_00402050(uVar2,3.0);
  fVar13 = FUN_00401500((double)(int)uVar2 * 0.1);
  local_178 = (double)fVar13;
  iVar5 = FUN_00401540((double)(int)uVar2,1.0);
  local_178 = local_178 + (double)iVar5;
  fVar13 = FUN_004020c0((double)(int)uVar2 + (double)(int)uVar2);
  local_160 = (double)fVar13;
  local_178 = local_178 + local_160;
  iVar5 = FUN_00402250((double)(int)uVar2 * 123.75);
  local_160 = (double)iVar5;
  fVar13 = FUN_00402560((int)(local_12c + 4),5);
  local_150 = (double)fVar13;
  local_160 = local_160 + local_150;
  fVar13 = FUN_00401480(local_168,2.0);
  local_150 = (double)fVar13;
  local_160 = local_160 + local_150;
  fVar13 = FUN_004014a0((float)(int)uVar2,0.0,1.0);
  local_150 = (double)fVar13;
  local_178 = local_178 + local_160 + local_150 + local_168;
  fVar14 = local_74;
  iVar5 = FUN_00402160((int *)&local_74,(uint)local_74,iStack_70,uStack_6c,iStack_68,local_13c,
                       iStack_138,uStack_134,iStack_130);
  uVar3 = local_154;
  uVar6 = FUN_004022a0(local_154);
  iVar7 = FUN_00402290(uVar3);
  uVar6 = iVar7 + (short)uVar6;
  FUN_00402880(uVar6 + *(uint *)(iVar5 + 8),
               ((int)uVar6 >> 0x1f) + *(int *)(iVar5 + 0xc) +
               (uint)CARRY4(uVar6,*(uint *)(iVar5 + 8)));
  local_178 = local_178 + (double)(fVar14 + local_170._4_4_);
  puVar8 = FUN_00401100(local_b4,uVar2,1.5);
  local_168 = (double)CONCAT44(local_168._4_4_,puVar8);
  local_12c[4] = *puVar8;
  local_12c[5] = puVar8[1];
  local_12c[6] = puVar8[2];
  local_12c[7] = puVar8[3];
  pcVar12 = (char *)&uStack_f4;
  local_12c[8] = puVar8[4];
  local_12c[9] = puVar8[5];
  local_12c[10] = puVar8[6];
  local_12c[0xb] = puVar8[7];
  local_fc = *(double *)(puVar8 + 8);
  uStack_f4 = puVar8[10];
  uStack_f0 = puVar8[0xb];
  local_ec = puVar8[0xc];
  uStack_e8 = puVar8[0xd];
  uStack_e4 = puVar8[0xe];
  uStack_e0 = puVar8[0xf];
  do {
    cVar1 = *pcVar12;
    pcVar12 = pcVar12 + 1;
  } while (cVar1 != '\0');
  local_160 = (double)CONCAT44(local_160._4_4_,(int)pcVar12 - ((int)&uStack_f4 + 1));
  pcVar9 = FUN_00401360(uVar2);
  pcVar12 = pcVar9 + 1;
  do {
    cVar1 = *pcVar9;
    pcVar9 = pcVar9 + 1;
  } while (cVar1 != '\0');
  local_154 = (int)pcVar9 - (int)pcVar12;
  local_150 = (double)CONCAT44(local_150._4_4_,uVar2 + 2);
  iVar5 = FUN_004011d0(0x65);
  uVar2 = local_158;
  iVar7 = FUN_004011d0(local_158 + 0x30);
  iVar10 = FUN_004022c0(uVar2 * 100);
  uVar6 = FUN_004013d0(local_150._0_4_,0xc,3);
  iVar7 = iVar7 + local_154;
  local_160 = (double)(int)local_160 + *(double *)(&DAT_004042d0 + ((int)local_160 >> 0x1f) * -8);
  fVar13 = FUN_00401170(*(int *)local_168,((int *)local_168)[1],*(double *)((int *)local_168 + 2),
                        *(double *)((int *)local_168 + 4),*(double *)((int *)local_168 + 6),
                        *(double *)((int *)local_168 + 8));
  local_170 = (double)fVar13 + local_160 + local_178;
  uVar4 = FUN_004021e0(0xabcd);
  uVar11 = FUN_004021c0(CONCAT22(extraout_var,uVar4));
  uVar2 = local_158;
  local_170 = (double)(uVar11 & 0xffff) + 0.0 + local_170 +
              (double)(int)(iVar5 + iVar7 + uVar6 + iVar10);
  iVar5 = FUN_00401680(local_158 + 10);
  dVar15 = (double)iVar5;
  local_178 = dVar15;
  uVar6 = FUN_00401050(2,uVar2);
  FUN_00402830(uVar6);
  local_178 = local_178 + dVar15;
  iVar5 = FUN_004015c0(uVar2 * 0x30,0x12,0);
  local_178 = local_178 + (double)iVar5;
  iVar5 = FUN_00402350(uVar2);
  local_168 = (double)iVar5 + local_178 + local_170;
  iVar5 = FUN_00401580(local_64 + 0x20,0x40,"%d:%s:%.2f",(char)uVar2);
  local_170 = (double)iVar5;
  fVar13 = (float10)FUN_00402330(4,1.0);
  local_178 = (double)(fVar13 + (float10)local_170 + (float10)local_168);
  iVar5 = FUN_00401090(uVar2,uVar3);
  local_170 = (double)iVar5;
  fVar13 = FUN_004010c0(&LAB_00402380,1.5);
  local_170 = (double)(fVar13 + (float10)local_170);
  fVar13 = FUN_004010c0(&LAB_004020a0,2.0);
  local_168 = (double)(fVar13 + (float10)local_170 + (float10)local_178);
  FUN_004015f0();
  FUN_00401f80(local_dc,(int *)local_12c,(int *)&local_74);
  pcVar9 = FUN_00402080(uVar2 + 2);
  pcVar12 = pcVar9 + 1;
  do {
    cVar1 = *pcVar9;
    pcVar9 = pcVar9 + 1;
  } while (cVar1 != '\0');
  iVar5 = FUN_004012e0(3);
  iVar7 = FUN_004012e0(2);
  iVar7 = iVar7 + (int)local_74;
  iVar10 = FUN_00401640(uVar2 + 2);
  local_178 = (double)(iVar10 + iVar7 + iVar5 + iStack_68) + local_168;
  iVar5 = FUN_00401300(&local_148,6);
  iVar7 = FUN_00402680(local_64);
  local_178 = local_178 +
              (double)(int)(pcVar9 + iVar7 + (iVar5 - (int)pcVar12)) +
              *(double *)
               (&DAT_004042d0 + ((int)(pcVar9 + iVar7 + (iVar5 - (int)pcVar12)) >> 0x1f) * -8);
  FUN_00402200(local_64);
  if ((int)uVar2 < 2) {
    pcVar12 = "hello";
  }
  else {
    pcVar12 = *(char **)(local_140 + 4);
  }
  iVar5 = FUN_00401280((byte *)"Hello",(byte *)pcVar12);
  iVar7 = FUN_004014d0(local_64,"esac");
  local_170 = (double)(iVar5 + iVar7) + local_178;
  FUN_00402190("%s %s %.3f\n",(char)local_64 + ' ');
  return (int)local_170 & 0xff;
}

