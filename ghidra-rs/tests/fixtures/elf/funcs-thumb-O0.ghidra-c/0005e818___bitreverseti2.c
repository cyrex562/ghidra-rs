
void __bitreverseti2(u128 a)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  byte bVar9;
  byte bVar10;
  byte bVar11;
  byte bVar12;
  byte bVar13;
  byte bVar14;
  byte bVar15;
  byte bVar16;
  uint *puVar17;
  undefined4 in_stack_00000000;
  undefined4 in_stack_00000004;
  
  puVar17 = (uint *)a;
  bVar5 = SUB161((undefined1  [16])a >> 0x40,0);
  bVar6 = SUB161((undefined1  [16])a >> 0x48,0);
  bVar7 = SUB161((undefined1  [16])a >> 0x50,0);
  bVar1 = SUB161((undefined1  [16])a >> 0x58,0);
                    /* Unresolved local var: u128 t@[???] */
  bVar8 = SUB161((undefined1  [16])a >> 0x60,0);
  bVar9 = SUB161((undefined1  [16])a >> 0x68,0);
  bVar10 = SUB161((undefined1  [16])a >> 0x70,0);
  bVar2 = SUB161((undefined1  [16])a >> 0x78,0);
  bVar11 = (byte)in_stack_00000000;
  bVar12 = (byte)((uint)in_stack_00000000 >> 8);
  bVar13 = (byte)((uint)in_stack_00000000 >> 0x10);
  bVar3 = (byte)((uint)in_stack_00000000 >> 0x18);
  bVar14 = (byte)in_stack_00000004;
  bVar15 = (byte)((uint)in_stack_00000004 >> 8);
  bVar16 = (byte)((uint)in_stack_00000004 >> 0x10);
  bVar4 = (byte)((uint)in_stack_00000004 >> 0x18);
  *puVar17 = (uint)(byte)((((((((bVar14 & 1) << 1 | bVar14 >> 1 & 1) << 1 | bVar14 >> 2 & 1) << 1 |
                             bVar14 >> 3 & 1) << 1 | bVar14 >> 4 & 1) << 1 | bVar14 >> 5 & 1) << 1 |
                          bVar14 >> 6 & 1) << 1 | bVar14 >> 7) << 0x18 |
             (uint)(byte)((((((((bVar15 & 1) << 1 | bVar15 >> 1 & 1) << 1 | bVar15 >> 2 & 1) << 1 |
                             bVar15 >> 3 & 1) << 1 | bVar15 >> 4 & 1) << 1 | bVar15 >> 5 & 1) << 1 |
                          bVar15 >> 6 & 1) << 1 | bVar15 >> 7) << 0x10 |
             (uint)(byte)((((((((bVar16 & 1) << 1 | bVar16 >> 1 & 1) << 1 | bVar16 >> 2 & 1) << 1 |
                             bVar16 >> 3 & 1) << 1 | bVar16 >> 4 & 1) << 1 | bVar16 >> 5 & 1) << 1 |
                          bVar16 >> 6 & 1) << 1 | bVar16 >> 7) << 8 |
             (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1) << 1 |
                             bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                          bVar4 >> 6 & 1) << 1 | bVar4 >> 7);
  puVar17[1] = (uint)(byte)((((((((bVar11 & 1) << 1 | bVar11 >> 1 & 1) << 1 | bVar11 >> 2 & 1) << 1
                               | bVar11 >> 3 & 1) << 1 | bVar11 >> 4 & 1) << 1 | bVar11 >> 5 & 1) <<
                             1 | bVar11 >> 6 & 1) << 1 | bVar11 >> 7) << 0x18 |
               (uint)(byte)((((((((bVar12 & 1) << 1 | bVar12 >> 1 & 1) << 1 | bVar12 >> 2 & 1) << 1
                               | bVar12 >> 3 & 1) << 1 | bVar12 >> 4 & 1) << 1 | bVar12 >> 5 & 1) <<
                             1 | bVar12 >> 6 & 1) << 1 | bVar12 >> 7) << 0x10 |
               (uint)(byte)((((((((bVar13 & 1) << 1 | bVar13 >> 1 & 1) << 1 | bVar13 >> 2 & 1) << 1
                               | bVar13 >> 3 & 1) << 1 | bVar13 >> 4 & 1) << 1 | bVar13 >> 5 & 1) <<
                             1 | bVar13 >> 6 & 1) << 1 | bVar13 >> 7) << 8 |
               (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1) << 1 |
                               bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                            bVar3 >> 6 & 1) << 1 | bVar3 >> 7);
  puVar17[2] = (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 | bVar8 >> 2 & 1) << 1 |
                               bVar8 >> 3 & 1) << 1 | bVar8 >> 4 & 1) << 1 | bVar8 >> 5 & 1) << 1 |
                            bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 0x18 |
               (uint)(byte)((((((((bVar9 & 1) << 1 | bVar9 >> 1 & 1) << 1 | bVar9 >> 2 & 1) << 1 |
                               bVar9 >> 3 & 1) << 1 | bVar9 >> 4 & 1) << 1 | bVar9 >> 5 & 1) << 1 |
                            bVar9 >> 6 & 1) << 1 | bVar9 >> 7) << 0x10 |
               (uint)(byte)((((((((bVar10 & 1) << 1 | bVar10 >> 1 & 1) << 1 | bVar10 >> 2 & 1) << 1
                               | bVar10 >> 3 & 1) << 1 | bVar10 >> 4 & 1) << 1 | bVar10 >> 5 & 1) <<
                             1 | bVar10 >> 6 & 1) << 1 | bVar10 >> 7) << 8 |
               (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1) << 1 |
                               bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                            bVar2 >> 6 & 1) << 1 | bVar2 >> 7);
  puVar17[3] = (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1) << 1 |
                               bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                            bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 0x18 |
               (uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1) << 1 |
                               bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 | bVar6 >> 5 & 1) << 1 |
                            bVar6 >> 6 & 1) << 1 | bVar6 >> 7) << 0x10 |
               (uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 | bVar7 >> 2 & 1) << 1 |
                               bVar7 >> 3 & 1) << 1 | bVar7 >> 4 & 1) << 1 | bVar7 >> 5 & 1) << 1 |
                            bVar7 >> 6 & 1) << 1 | bVar7 >> 7) << 8 |
               (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1) << 1 |
                               bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                            bVar1 >> 6 & 1) << 1 | bVar1 >> 7);
  return;
}

