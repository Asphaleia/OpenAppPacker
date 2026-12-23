import sys

h = 0xCBF29CE484222325
with open(sys.argv[1], "rb") as handle:
    data = handle.read()
for byte in data:
    h = ((h ^ byte) * 0x100000001B3) % (1 << 64)
print("%d:%x" % (len(data), h))
