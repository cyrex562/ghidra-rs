
u64 __bitreversedi2(u64 a)

{
  byte bVar2;
  byte bVar1;
  byte bVar4;
  byte bVar3;
  byte bVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  
  bVar1 = (byte)((a & 0xff000000ff) >> 0x20);
  bVar5 = (byte)(a >> 0x28);
  bVar6 = (byte)(a >> 0x30);
  bVar2 = (byte)(a >> 0x38);
                    /* Unresolved local var: u64 t@[???] */
  bVar3 = (byte)(a & 0xff000000ff);
  bVar7 = (byte)(a >> 8);
  bVar8 = (byte)(a >> 0x10);
  bVar4 = (byte)(a >> 0x18);
  return CONCAT44((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1) << 1
                                  | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) <<
                                1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x18 |
                  (uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 | bVar7 >> 2 & 1) << 1
                                  | bVar7 >> 3 & 1) << 1 | bVar7 >> 4 & 1) << 1 | bVar7 >> 5 & 1) <<
                                1 | bVar7 >> 6 & 1) << 1 | bVar7 >> 7) << 0x10 |
                  (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 | bVar8 >> 2 & 1) << 1
                                  | bVar8 >> 3 & 1) << 1 | bVar8 >> 4 & 1) << 1 | bVar8 >> 5 & 1) <<
                                1 | bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 8 |
                  (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1) << 1
                                  | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) <<
                                1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7),
                  (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1) << 1
                                  | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) <<
                                1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7) << 0x18 |
                  (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1) << 1
                                  | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) <<
                                1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 0x10 |
                  (uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1) << 1
                                  | bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 | bVar6 >> 5 & 1) <<
                                1 | bVar6 >> 6 & 1) << 1 | bVar6 >> 7) << 8 |
                  (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1) << 1
                                  | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) <<
                                1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
}

