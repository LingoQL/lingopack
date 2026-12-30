extends SceneTree
func _init():
    var f = FileAccess.open("res://out/marker.txt", FileAccess.WRITE)
    f.store_string("hello from gdscript fixture\n")
    f.close()
    print("hello from gdscript fixture")
    quit()
