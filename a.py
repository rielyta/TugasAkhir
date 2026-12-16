def print_ganjil(l, n):
    for i in range(l, n + 1):
        if i % 2 != 0:
            print(i)


if __name__ == "__main__":
    l = int(input("Masukkan batas bawah: "))
    n = int(input("Masukkan batas atas: "))
    print_ganjil(l, n)
