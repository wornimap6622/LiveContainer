//
//  LCContainerView.swift
//  LiveContainerSwiftUI
//
//  Created by s s on 2024/12/6.
//

import SwiftUI

protocol LCContainerViewDelegate {
    func unbindContainer(container: LCContainer)
    func setDefaultContainer(container: LCContainer)
    func saveContainer(container: LCContainer)
    
    func getSettingsBundle() -> Bundle?
    func getContainerURL(container: LCContainer) -> URL
    func getBundleId() -> String
}

// 伪造机型列表（machine 标识 -> 显示名）
private let SPOOF_MODELS: [(machine: String, name: String)] = [
    ("", "随机机型"),
    ("iPhone12,1", "iPhone 11"),
    ("iPhone12,3", "iPhone 11 Pro"),
    ("iPhone12,5", "iPhone 11 Pro Max"),
    ("iPhone12,8", "iPhone SE (2nd)"),
    ("iPhone13,1", "iPhone 12 mini"),
    ("iPhone13,2", "iPhone 12"),
    ("iPhone13,3", "iPhone 12 Pro"),
    ("iPhone13,4", "iPhone 12 Pro Max"),
    ("iPhone14,4", "iPhone 13 mini"),
    ("iPhone14,5", "iPhone 13"),
    ("iPhone14,7", "iPhone 14"),
    ("iPhone14,8", "iPhone 14 Plus"),
    ("iPhone14,2", "iPhone 13 Pro"),
    ("iPhone14,3", "iPhone 13 Pro Max"),
    ("iPhone15,2", "iPhone 14 Pro"),
    ("iPhone15,3", "iPhone 14 Pro Max"),
    ("iPhone15,4", "iPhone 15"),
    ("iPhone15,5", "iPhone 15 Plus"),
    ("iPhone16,1", "iPhone 15 Pro"),
    ("iPhone16,2", "iPhone 15 Pro Max"),
    ("iPhone17,1", "iPhone 16 Pro"),
    ("iPhone17,2", "iPhone 16 Pro Max"),
    ("iPhone17,3", "iPhone 16"),
    ("iPhone17,4", "iPhone 16 Plus"),
    ("iPhone18,1", "iPhone 17 Pro"),
    ("iPhone18,2", "iPhone 17 Pro Max"),
    ("iPhone18,3", "iPhone 17"),
    ("iPhone18,4", "iPhone Air"),
    ("iPhone19,3", "iPhone 18 Pro"),
    ("iPhone19,4", "iPhone 18 Pro Max"),
]

struct LCContainerView : View {
    @ObservedObject var container : LCContainer
    let delegate : LCContainerViewDelegate
    @Binding var uiDefaultDataFolder : String?
    @State var settingsBundle : Bundle? = nil
    
    @StateObject private var removeContainerAlert = YesNoHelper()
    @StateObject private var deleteDataAlert = YesNoHelper()
    @StateObject private var removeKeychainAlert = YesNoHelper()
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var sharedModel : SharedModel
    @State private var typingContainerName : String = ""
    @State private var showLocationPicker = false
    @State private var typingIDFV: String = ""
    @State private var inUse = false
    @State private var runningLC : String? = nil
    
    @State private var errorShow = false
    @State private var errorInfo = ""
    @State private var successShow = false
    @State private var successInfo = ""
    
    init(container: LCContainer, uiDefaultDataFolder : Binding<String?>, delegate: LCContainerViewDelegate) {
        self._container = ObservedObject(initialValue: container)
        self.delegate = delegate
        self._typingContainerName = State(initialValue: container.name)
        self._uiDefaultDataFolder = Binding(projectedValue: uiDefaultDataFolder)
    }
    
    var body: some View {
        Form {
            if !(container.storageBookMark != nil && container.resolvedContainerURL == nil) {
                
                Section {
                    HStack {
                        Text("lc.container.containerName".loc)
                        Spacer()
                        TextField("lc.container.containerName".loc, text: $typingContainerName)
                            .multilineTextAlignment(.trailing)
                            .onSubmit {
                                container.name = typingContainerName
                                saveContainer()
                            }
                    }
                    HStack {
                        Text("lc.container.containerFolderName".loc)
                        Spacer()
                        Text(container.folderName)
                            .foregroundStyle(.gray)
                    }
                    Toggle(isOn: $container.isolateAppGroup) {
                        Text("lc.container.isolateAppGroup".loc)
                    }
                    .onChange(of: container.isolateAppGroup) { newValue in
                        saveContainer()
                    }
                    
                    if let settingsBundle {
                        NavigationLink {
                            AppPreferenceView(bundleId: delegate.getBundleId(), settingsBundle: settingsBundle, containerURL: delegate.getContainerURL(container: container))
                        } label: {
                            Text("lc.container.preferences".loc)
                        }
                    }
                    if container.folderName == uiDefaultDataFolder {
                        Text("lc.container.alreadyDefaultContainer".loc)
                            .foregroundStyle(.gray)
                    } else {
                        Button {
                            setAsDefault()
                        } label: {
                            Text("lc.container.setDefaultContainer".loc)
                        }
                    }
                } footer: {
                    Text("lc.container.defaultContainerDesc".loc)
                }
                
                Section {
                    Toggle(isOn: $container.spoofIdentifierForVendor) {
                        Text("lc.container.spoofIdentifierForVendor".loc)
                    }
                    .onChange(of: container.spoofIdentifierForVendor) { newValue in
                        saveContainer()
                    }
                    
                    if container.spoofIdentifierForVendor {
                        HStack {
                            Text("UUID")
                            TextField("lc.common.auto".loc, text: $typingIDFV)
                                .multilineTextAlignment(.trailing)
                                .onSubmit {
                                    saveIDFV()
                                }
                        }
                    }
                    
                    Picker(selection: $container.spoofModel) {
                        ForEach(SPOOF_MODELS, id: \.machine) { m in
                            Text(m.name).tag(m.machine)
                        }
                    } label: {
                        Text("伪造机型")
                    }
                    .onChange(of: container.spoofModel) { newValue in
                        saveModel()
                    }
                }

                Section {
                    Toggle(isOn: $container.spoofLocationEnabled) {
                        Text("伪装定位")
                    }
                    .onChange(of: container.spoofLocationEnabled) { _ in
                        saveContainer()
                    }
                    if container.spoofLocationEnabled {
                        Button {
                            showLocationPicker = true
                        } label: {
                            HStack {
                                Text("选择位置")
                                Spacer()
                                Text(locationSummary).foregroundStyle(.gray)
                            }
                        }
                        .sheet(isPresented: $showLocationPicker) {
                            LCLocationPickerView(latitude: $container.spoofLatitude,
                                                 longitude: $container.spoofLongitude,
                                                 name: $container.spoofLocationName) {
                                saveContainer()
                            }
                        }
                    }
                } footer: {
                    Text("开启后，容器内 App 读到的定位为本机所选坐标")
                }

                Section {
                    if inUse {
                        Text("lc.container.inUse".loc)
                            .foregroundStyle(.gray)
                        
                    } else {
                        if !container.isShared || container.storageBookMark != nil {
                            Button {
                                openDataFolder()
                            } label: {
                                Text("lc.appBanner.openDataFolder".loc)
                            }
                            Button {
                                unbindContainer()
                            } label: {
                                Text("lc.container.unbind".loc)
                            }
                        }
                        Button(role:.destructive) {
                            Task { await deleteData() }
                        } label: {
                            Text("lc.container.deleteData".loc)
                        }
                        
                        Button(role:.destructive) {
                            Task { await cleanUpKeychain() }
                        } label: {
                            Text("lc.settings.cleanKeychain".loc)
                        }
                        
                        if(container.storageBookMark == nil) {
                            Button(role:.destructive) {
                                Task { await removeContainer() }
                            } label: {
                                Text("lc.container.removeContainer".loc)
                            }
                        }
                        
                    }
                }
            } else {
                Section {
                    if container.bookmarkResolved {
                        Text("lc.container.externalStorageUnavailable".loc)
                    } else {
                        Text("lc.container.bookmarkResolveInProgress".loc)
                    }

                }
                
                Section {
                    Button(role:.destructive) {
                        Task { await removeContainer() }
                    } label: {
                        Text("lc.container.removeContainer".loc)
                    }
                }
            }
        }
        .navigationTitle(container.name)
        .navigationBarTitleDisplayMode(.inline)
        .alert("lc.common.error".loc, isPresented: $errorShow){
        } message: {
            Text(errorInfo)
        }
        .alert("lc.common.success".loc, isPresented: $successShow){
        } message: {
            Text(successInfo)
        }
        
        .alert("lc.container.removeContainer".loc, isPresented: $removeContainerAlert.show) {
            Button(role: .destructive) {
                removeContainerAlert.close(result: true)
            } label: {
                Text("lc.common.delete".loc)
            }
            Button("lc.common.cancel".loc, role: .cancel) {
                removeContainerAlert.close(result: false)
            }
        } message: {
            Text("lc.container.removeContainerDesc".loc)
        }
        
        .alert("lc.container.deleteData".loc, isPresented: $deleteDataAlert.show) {
            Button(role: .destructive) {
                deleteDataAlert.close(result: true)
            } label: {
                Text("lc.common.delete".loc)
            }
            Button("lc.common.cancel".loc, role: .cancel) {
                deleteDataAlert.close(result: false)
            }
        } message: {
            Text("lc.container.deleteDataDesc".loc)
        }
        
        .alert("lc.settings.cleanKeychain".loc, isPresented: $removeKeychainAlert.show) {
            Button(role: .destructive) {
                removeKeychainAlert.close(result: true)
            } label: {
                Text("lc.common.delete".loc)
            }
            Button("lc.common.cancel".loc, role: .cancel) {
                removeKeychainAlert.close(result: false)
            }
        } message: {
            Text("lc.container.removeKeychainDesc".loc)
        }
        .onAppear() {
            container.reloadInfoPlist()
            if let spoofedIDFV = container.spoofedIdentifier {
                typingIDFV = spoofedIDFV
            }
            settingsBundle = delegate.getSettingsBundle()
            runningLC = LCSharedUtils.getContainerUsingLCScheme(withFolderName: container.folderName)
            inUse = runningLC != nil
        }
        
    }
    
    var locationSummary: String {
        if !container.spoofLocationName.isEmpty {
            return container.spoofLocationName
        }
        if container.spoofLatitude == 0 && container.spoofLongitude == 0 {
            return "未选择"
        }
        return String(format: "%.5f, %.5f", container.spoofLatitude, container.spoofLongitude)
    }

    func saveIDFV() {
        guard let newIDFV = UUID(uuidString: typingIDFV) else {
            errorInfo = "lc.container.invalidIDFV".loc
            errorShow = true
            return
        }
        container.spoofedIdentifier = newIDFV.uuidString
        delegate.saveContainer(container: container)
    }

    func saveModel() {
        // 1. 写 .xh_spoof_model.txt 到容器 Documents，供 XHSpoof 读取
        let docDir = LCPath.dataPath.appendingPathComponent(container.folderName).appendingPathComponent("Documents")
        do {
            try FileManager.default.createDirectory(at: docDir, withIntermediateDirectories: true)
            let specPath = docDir.appendingPathComponent(".xh_spoof_model.txt")
            try container.spoofModel.write(to: specPath, atomically: true, encoding: .utf8)
            // 删除旧身份，强制下次启动按新机型重新生成
            let identPath = docDir.appendingPathComponent(".xh_spoof_identity.plist")
            if FileManager.default.fileExists(atPath: identPath.path) {
                try FileManager.default.removeItem(at: identPath)
            }
        } catch {
            // 容器目录不存在时忽略，下次启动探探前会再写
        }
        delegate.saveContainer(container: container)
    }

    func saveContainer() {
        if let usingLC = LCSharedUtils.getContainerUsingLCScheme(withFolderName: container.folderName) {
            errorInfo = "lc.container.inUseBy %@".localizeWithFormat(usingLC)
            errorShow = true
            return
        }
        
        delegate.saveContainer(container: container)
    }
    
    func openDataFolder() {
        let url = URL(string:"shareddocuments://\(LCPath.dataPath.path)/\(container.folderName)")
        UIApplication.shared.open(url!)
    }
    
    func setAsDefault() {
        delegate.setDefaultContainer(container: container)
    }
    
    func removeContainer() async {
        if let usingLC = LCSharedUtils.getContainerUsingLCScheme(withFolderName: container.folderName) {
            errorInfo = "lc.container.inUseBy %@".localizeWithFormat(usingLC)
            errorShow = true
            return
        }
        guard let ans = await removeContainerAlert.open(), ans else {
            return
        }
        do {
            let fm = FileManager.default
            try fm.removeItem(at: container.containerURL)
        } catch {
            errorInfo = error.localizedDescription
            errorShow = true
            return
        }
        
        dismiss()
        delegate.unbindContainer(container: container)
    }
    
    func unbindContainer() {
        if let usingLC = LCSharedUtils.getContainerUsingLCScheme(withFolderName: container.folderName) {
            errorInfo = "lc.container.inUseBy %@".localizeWithFormat(usingLC)
            errorShow = true
            return
        }
        
        dismiss()
        delegate.unbindContainer(container: container)
    }
    
    func cleanUpKeychain() async {
        if let usingLC = LCSharedUtils.getContainerUsingLCScheme(withFolderName: container.folderName) {
            errorInfo = "lc.container.inUseBy %@".localizeWithFormat(usingLC)
            errorShow = true
            return
        }
        guard let ans = await removeKeychainAlert.open(), ans else {
            return
        }
        
        LCUtils.removeAppKeychain(dataUUID: container.folderName)
    }
    
    func deleteData() async {
        if let usingLC = LCSharedUtils.getContainerUsingLCScheme(withFolderName: container.folderName) {
            errorInfo = "lc.container.inUseBy %@".localizeWithFormat(usingLC)
            errorShow = true
            return
        }
        guard let ans = await deleteDataAlert.open(), ans else {
            return
        }
        do {
            let fm = FileManager.default
            for file in try fm.contentsOfDirectory(at: container.containerURL, includingPropertiesForKeys: nil) {
                if file.lastPathComponent == "LCContainerInfo.plist" {
                    continue
                }
                try fm.removeItem(at: file)
            }
        } catch {
            errorInfo = error.localizedDescription
            errorShow = true
        }
    }
}


// MARK: - 定位选点（地图搜索 + 长按选点）
import MapKit

struct LCLocationPickerView: View {
    @Binding var latitude: Double
    @Binding var longitude: Double
    @Binding var name: String
    var onDone: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var query: String = ""
    @State private var pin: CLLocationCoordinate2D
    @State private var region: MKCoordinateRegion
    @State private var results: [MKMapItem] = []
    @State private var searching = false

    init(latitude: Binding<Double>, longitude: Binding<Double>,
         name: Binding<String>, onDone: @escaping () -> Void) {
        self._latitude = latitude
        self._longitude = longitude
        self._name = name
        self.onDone = onDone
        let lat = latitude.wrappedValue == 0 ? 39.9042 : latitude.wrappedValue
        let lon = longitude.wrappedValue == 0 ? 116.4074 : longitude.wrappedValue
        let c = CLLocationCoordinate2D(latitude: lat, longitude: lon)
        self._pin = State(initialValue: c)
        self._region = State(initialValue: MKCoordinateRegion(center: c,
            span: MKCoordinateSpan(latitudeDelta: 0.05, longitudeDelta: 0.05)))
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("选择位置").font(.headline)
                Spacer()
                Button("取消") { dismiss() }
            }
            .padding(.horizontal)
            .padding(.top, 14)
            .padding(.bottom, 8)

            HStack(spacing: 8) {
                TextField("搜索地点", text: $query)
                    .textFieldStyle(.roundedBorder)
                    .submitLabel(.search)
                    .onSubmit { search() }
                Button(searching ? "搜索中" : "搜索") { search() }
                    .disabled(query.isEmpty || searching)
            }
            .padding(.horizontal)
            .padding(.bottom, 6)

            if !results.isEmpty {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 0) {
                        ForEach(results, id: \.self) { item in
                            Button {
                                let c = item.placemark.coordinate
                                pin = c
                                region = MKCoordinateRegion(center: c,
                                    span: MKCoordinateSpan(latitudeDelta: 0.02, longitudeDelta: 0.02))
                                results = []
                            } label: {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(item.name ?? "地点")
                                        .foregroundStyle(.primary)
                                    Text(item.placemark.title ?? "")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.vertical, 7)
                                .padding(.horizontal)
                            }
                        }
                    }
                }
                .frame(maxHeight: 190)
                .background(Color(.secondarySystemBackground))
            }

            LCLongPressMap(pin: $pin, region: $region)
                .ignoresSafeArea(edges: .bottom)

            HStack {
                Text(String(format: "%.5f, %.5f", pin.latitude, pin.longitude))
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Spacer()
                Button("保存") { saveWithName() }
                    .buttonStyle(.borderedProminent)
            }
            .padding()
        }
    }

    private func saveWithName() {
        let loc = CLLocation(latitude: pin.latitude, longitude: pin.longitude)
        CLGeocoder().reverseGeocodeLocation(loc) { placemarks, _ in
            var parts: [String] = []
            if let p = placemarks?.first {
                for s in [p.administrativeArea, p.locality, p.subLocality] {
                    if let s = s, !s.isEmpty, !parts.contains(s) { parts.append(s) }
                }
                if parts.isEmpty, let n = p.name, !n.isEmpty { parts.append(n) }
            }
            DispatchQueue.main.async {
                latitude = pin.latitude
                longitude = pin.longitude
                name = parts.joined(separator: "·")
                onDone()
                dismiss()
            }
        }
    }

    private func search() {
        searching = true
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { searching = false; return }

        // 先地理编码：把「泰国 / 曼谷 / 巴黎」这类国家·地区·城市名直接解析成坐标，
        // 避免 MKLocalSearch 被当前视野 region 带偏、命中国内同名餐厅。
        CLGeocoder().geocodeAddressString(q) { [self] placemarks, geErr in
            if let p = placemarks?.first, let c = p.location?.coordinate {
                // 国家/地区/城市级别：放大到行政区级别视野
                let isAdmin = p.administrativeArea != nil || p.country != nil || p.locality != nil
                let span = isAdmin
                    ? MKCoordinateSpan(latitudeDelta: 8.0, longitudeDelta: 8.0)
                    : MKCoordinateSpan(latitudeDelta: 0.03, longitudeDelta: 0.03)
                pin = c
                region = MKCoordinateRegion(center: c, span: span)
                results = []
                searching = false
                return
            }

            // geocode 失败则退回 MKLocalSearch，且不设 region 视野限定，让系统全局搜。
            let req = MKLocalSearch.Request()
            req.naturalLanguageQuery = q
            MKLocalSearch(request: req).start { resp, _ in
                searching = false
                results = resp?.mapItems ?? []
                if let first = results.first {
                    let c = first.placemark.coordinate
                    region = MKCoordinateRegion(center: c,
                        span: MKCoordinateSpan(latitudeDelta: 0.03, longitudeDelta: 0.03))
                }
            }
        }
    }
}

struct LCLongPressMap: UIViewRepresentable {
    @Binding var pin: CLLocationCoordinate2D
    @Binding var region: MKCoordinateRegion

    func makeUIView(context: Context) -> MKMapView {
        let mv = MKMapView()
        mv.delegate = context.coordinator
        mv.setRegion(region, animated: false)
        context.coordinator.lastSet = region
        let lp = UILongPressGestureRecognizer(target: context.coordinator,
                                              action: #selector(Coordinator.onLongPress(_:)))
        mv.addGestureRecognizer(lp)
        return mv
    }

    func updateUIView(_ uiView: MKMapView, context: Context) {
        let c = context.coordinator
        // 只在"外部主动改了 region"（搜索选中/初始）时移动地图。
        // 原来这里无条件比对 uiView.region 与 region，用户手动拖动地图后，
        // 任何一次 SwiftUI 刷新都会把画面拽回 region 记录的旧中心 —— 就是那个"一两秒回弹"。
        // 现在用 lastSet 记录"上一次设置的中心"：只有 region 与 lastSet 不同才说明是外部改的。
        if !Self.coordNear(region.center, c.lastSet.center) {
            c.lastSet = region
            c.suppressCallback = true
            uiView.setRegion(region, animated: true)
        }
        if !Self.coordNear(c.lastPin, pin) {
            c.lastPin = pin
            uiView.removeAnnotations(uiView.annotations)
            let a = MKPointAnnotation()
            a.coordinate = pin
            uiView.addAnnotation(a)
        }
    }

    static func coordNear(_ a: CLLocationCoordinate2D, _ b: CLLocationCoordinate2D) -> Bool {
        return fabs(a.latitude - b.latitude) < 1e-7 && fabs(a.longitude - b.longitude) < 1e-7
    }

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    final class Coordinator: NSObject, MKMapViewDelegate {
        var parent: LCLongPressMap
        var lastSet: MKCoordinateRegion
        var lastPin: CLLocationCoordinate2D
        var suppressCallback = false

        init(_ p: LCLongPressMap) {
            parent = p
            lastSet = p.region
            lastPin = p.pin
        }

        @objc func onLongPress(_ g: UILongPressGestureRecognizer) {
            guard g.state == .began, let mv = g.view as? MKMapView else { return }
            let pt = g.location(in: mv)
            parent.pin = mv.convert(pt, toCoordinateFrom: mv)
        }

        // 用户拖动/缩放结束后，把地图真实中心同步回 region。
        // 这样 SwiftUI 的状态与画面一致，下一次 updateUIView 不会认为"需要纠正"。
        func mapView(_ mapView: MKMapView, regionDidChangeAnimated animated: Bool) {
            if suppressCallback { suppressCallback = false; return }
            lastSet = mapView.region
            if !LCLongPressMap.coordNear(parent.region.center, mapView.region.center) {
                parent.region = mapView.region
            }
        }
    }
}
